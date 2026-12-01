"""Domain-disjoint offline development training and replay. Scores are not calibrated real-world risks."""

import json, hashlib
from pathlib import Path
from urllib.parse import urlsplit
import numpy as np
from scipy.special import expit, logit
from scipy.optimize import minimize
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import balanced_accuracy_score


def key(s):
    return hashlib.sha256(s.encode()).hexdigest()


H_NAMES = [
    "old_title_overlap",
    "distinct_titles",
    "same_login_title",
    "old_login_form_support",
    "previously_seen_nonroot_path",
    "persistent_title_overlap",
    "prior_title_host_identity",
]


def history_vector(r, snaps, asof):
    valid = []
    for s in snaps:
        rec = (s or {}).get("record")
        if rec and len(rec.get("ts", "")) == 14 and rec["ts"] < asof:
            valid.append(s)
    hits = len(valid)
    vals = np.zeros(len(H_NAMES))
    state = (
        "record"
        if hits
        else (
            "no_root_hit"
            if len(snaps) == 2
            and all(s and s.get("state") == "no_root_hit" for s in snaps)
            else "incomplete"
        )
    )
    if r.get("tenant") and hits:
        return vals.tolist(), "parent_only", hits, False
    titles = set(r.get("title_tokens", []))
    path = r.get("path", "/").rstrip("/").lower()
    for s in valid:
        record = s["record"]
        oldpath = urlsplit(record.get("url", "")).path.rstrip("/").lower()
        vals[4] = max(vals[4], int(bool(path) and oldpath == path))
        old = s.get("old_html")
        if not old or old.get("timestamp") != record["ts"]:
            continue
        before = set(old["title_tokens"])
        both = bool(titles and before)
        match = len(before & titles) / max(1, len(before | titles))
        vals[0] = match
        vals[1] = int(both and not (before & titles))
        vals[2] = match * int(old["login"])
        vals[3] = float(old["login"] and old["dom"][4] and r["dom"][4])
        vals[5] = match * int(hits == 2)
        vals[6] = float(both and old["dom"][16] and r["dom"][16])
    return vals.tolist(), state, hits, any(s.get("old_html") for s in valid)


def data(r, kind):
    if kind == "dom":
        return r["dom"]
    if kind == "global":
        return r["global_pixels"]
    return r["global_pixels"] + r["visual"]


def weights(rows):
    from collections import Counter

    counts = Counter((r["source"], r["y"]) for r in rows)
    return np.array(
        [len(rows) / (len(counts) * counts[r["source"], r["y"]]) for r in rows]
    )


def fit(rows, kind, algo):
    X = np.array([data(r, kind) for r in rows])
    y = [r["y"] for r in rows]
    w = weights(rows)
    if algo == "logistic":
        mdl = make_pipeline(
            StandardScaler(), LogisticRegression(C=0.12, max_iter=800, random_state=494)
        )
        mdl.fit(X, y, logisticregression__sample_weight=w)
    else:
        mdl = ExtraTreesClassifier(
            n_estimators=140,
            min_samples_leaf=4,
            max_features=0.75,
            random_state=494,
            n_jobs=1,
        )
        mdl.fit(X, y, sample_weight=w)
    return mdl


def predict(m, r, k):
    return float(m.predict_proba([data(r, k)])[0, 1])


def berror(y, p, w, cut=0.5):
    return float(1 - balanced_accuracy_score(y, np.asarray(p) >= cut, sample_weight=w))


def objective(y, p, w):
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.average(-y * np.log(p) - (1 - y) * np.log1p(-p), weights=w)


def pool(d, v, a):
    return expit(
        (1 - a) * logit(np.clip(d, 0.001, 0.999)) + a * logit(np.clip(v, 0.001, 0.999))
    )


def shift(p, h, b):
    return expit(logit(np.clip(p, 0.001, 0.999)) + np.asarray(h) @ b)


def fit_history(p, h, y, w):
    def loss(b):
        q = shift(p, h, b)
        return objective(y, q, w) + 0.018 * sum(b * b)

    return minimize(loss, np.zeros(len(H_NAMES)), method="BFGS", tol=1e-7).x


def learn(rows):
    folds = np.array([int(key("fold-r2/" + r["group"])[:8], 16) % 5 for r in rows])
    y = np.array([r["y"] for r in rows])
    idx = np.arange(len(y))
    oof = {}
    bundle = {}
    receipt = {}
    for k in ["dom", "global", "views"]:
        ix = idx if k == "dom" else idx[[bool(r.get("visual")) for r in rows]]
        w = weights([rows[i] for i in ix])
        options = []
        for algo in ("logistic", "extra_trees"):
            p = np.full(len(rows), np.nan)
            for fold in range(5):
                tr = ix[folds[ix] != fold]
                vl = ix[folds[ix] == fold]
                m = fit([rows[i] for i in tr], k, algo)
                p[vl] = m.predict_proba([data(rows[i], k) for i in vl])[:, 1]
            options.append((objective(y[ix], p[ix], w), algo, p))
        loss, algo, p = min(options, key=lambda x: x[0])
        oof[k] = p
        receipt[k] = {a: float(v) for v, a, _ in options}
        bundle[k] = fit([rows[i] for i in ix], k, algo)
    # Presence of a historical rank never enters a learner. Model-selection rows include both classes.
    paired = idx[np.isfinite(oof["views"])]
    w = weights([rows[i] for i in paired])
    opts = []
    for a in (0.0, 0.15, 0.30, 0.45, 0.60, 1.0):
        pred = pool(oof["dom"][paired], oof["views"][paired], a)
        opts.append((objective(y[paired], pred, w), a))
    _, a = min(opts)
    bundle["visual_weight"] = a
    receipt["pool_oof"] = {str(ww): float(v) for v, ww in opts}
    base = oof["dom"].copy()
    base[paired] = pool(base[paired], oof["views"][paired], a)
    unknown = idx[[not r["ranked"] for r in rows]]
    w = weights([rows[i] for i in unknown])
    h = np.array([r["history"] for r in rows])
    hp = base.copy()
    for fold in range(5):
        tr = unknown[folds[unknown] != fold]
        val = unknown[folds[unknown] == fold]
        b = fit_history(base[tr], h[tr], y[tr], weights([rows[i] for i in tr]))
        hp[val] = shift(base[val], h[val], b)
    bl, hl = (
        objective(y[unknown], base[unknown], w),
        objective(y[unknown], hp[unknown], w),
    )
    be, he = berror(y[unknown], base[unknown], w), berror(y[unknown], hp[unknown], w)
    bundle["history_coef"] = fit_history(base[unknown], h[unknown], y[unknown], w)
    bundle["use_history"] = bool(hl < bl and he <= be + 0.01)
    receipt.update(
        visual_weight=a,
        history_enabled=bundle["use_history"],
        history_oof_logloss=[bl, hl],
        history_oof_balanced_error=[be, he],
        history_coefficients=bundle["history_coef"].tolist(),
        threshold=0.5,
    )
    return bundle, receipt


def score(bundle, r):
    d = predict(bundle["dom"], r, "dom")
    out = {"static": d}
    if r.get("visual"):
        v = predict(bundle["views"], r, "views")
        out.update(
            global_only=predict(bundle["global"], r, "global"),
            two_views=v,
            hybrid_no_history=float(pool(d, v, bundle["visual_weight"])),
        )
    else:
        out["hybrid_no_history"] = d
    base = out["hybrid_no_history"]
    out["history_challenger"] = (
        float(shift(base, r["history"], bundle["history_coef"]))
        if any(r["history"])
        else base
    )
    out["selected"] = out["history_challenger"] if bundle["use_history"] else base
    return out
