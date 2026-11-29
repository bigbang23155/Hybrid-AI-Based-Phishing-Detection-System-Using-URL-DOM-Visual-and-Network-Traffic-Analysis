"""Train-only model and threshold selection. Fresh confirmation rows never enter fit."""

import argparse
import functools
import operator
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from research.full_model_v2.features import FEATURES
from research.full_model_v2.model import MODS, usable, validate
from research.submission_v3.challenge import stratum
from research.submission_v3.corrective import weights
from research.submission_v3.pipeline import infer, read_rows, write_json
from research.submission_v3.release import read_bundle, sha

from .features import HTTP_NAMES, SEMANTIC_NAMES

SEED = 4941129
STATIC_SPECS = {
    "size": ("size", "lr"),
    "url": ("url", "et"),
    "dom": ("dom", "et"),
    "legacy_features": ("ud", "et"),
    "new_only": ("sem", "hgb"),
    "identity_ratios": ("ratios", "hgb"),
    "all_tree": ("extended", "et"),
    "all_boost": ("extended", "hgb"),
    "all_linear": ("extended", "lr"),
}
NATIVE_SPECS = {
    "http20": ("http20", "lr"),
    "http42": ("http", "lr"),
    "http_context": ("httpplus", "lr"),
    "http_tree": ("httpplus", "et"),
    "visual": ("visual", "et"),
    "native_dom": ("domsem", "et"),
    "joint_legacy": ("jointbase", "et"),
    "joint_extended": ("joint", "et"),
}


def parts(row, rep):
    fs = row["features"]
    sem = row.get("sem", [None] * len(SEMANTIC_NAMES))
    net = row.get("net", [None] * len(HTTP_NAMES))
    if rep in fs:
        return fs[rep]
    if rep == "size":
        return [fs["dom"][0], fs["dom"][23]]
    if rep == "sem":
        return sem
    if rep == "ud":
        return fs["url"] + fs["dom"]
    if rep == "domsem":
        return fs["dom"] + sem
    if rep == "extended":
        return fs["url"] + fs["dom"] + sem
    if rep == "ratios":
        names = FEATURES["dom"]
        return (
            fs["url"]
            + [v for n, v in zip(names, fs["dom"]) if "ratio" in n or "_per_" in n]
            + [v for n, v in zip(SEMANTIC_NAMES, sem) if not n.startswith("log_")]
        )
    if rep == "http20":
        return fs["http"][:20]
    if rep == "httpplus":
        return fs["http"] + net
    if rep == "jointbase":
        return functools.reduce(operator.iadd, (fs[k] for k in MODS), [])
    if rep == "joint":
        return functools.reduce(operator.iadd, (fs[k] for k in MODS), []) + sem + net
    raise ValueError(rep)


def matrix(rows, rep):
    return np.asarray([parts(r, rep) for r in rows], dtype=float)


def estimator(family):
    impute = SimpleImputer(
        strategy="median", add_indicator=True, keep_empty_features=True
    )
    if family == "lr":
        return make_pipeline(
            impute,
            StandardScaler(),
            LogisticRegression(C=0.22, max_iter=1000, random_state=SEED),
        )
    if family == "et":
        return make_pipeline(
            impute,
            ExtraTreesClassifier(
                n_estimators=160,
                max_features=0.7,
                min_samples_leaf=3,
                n_jobs=2,
                random_state=SEED,
            ),
        )
    return make_pipeline(
        impute,
        HistGradientBoostingClassifier(
            max_iter=100,
            max_leaf_nodes=15,
            min_samples_leaf=12,
            l2_regularization=3,
            random_state=SEED,
        ),
    )


def fit_group(
    rows, specs, weights_by_cell, seed=SEED, stratify_cells=False, fit_all=True
):
    groups = np.array([r["group"] for r in rows])
    labels = np.array([r["label"] for r in rows])
    levels = np.array([stratum(r["features"]["dom"][0]) for r in rows])
    cv = StratifiedGroupKFold(5, shuffle=True, random_state=seed)
    strata = (
        [str(y) + "-" + s for y, s in zip(labels, levels)] if stratify_cells else labels
    )
    folds = list(cv.split(labels, strata, groups))
    full = {}
    oof = {}
    ledger = []
    for k, (tr, va) in enumerate(folds):
        if set(groups[tr]) & set(groups[va]):
            raise ValueError("fold leakage")
        ledger.extend({"id": rows[i]["id"], "group": groups[i], "fold": k} for i in va)
    for name, (rep, family) in specs.items():
        x = matrix(rows, rep)
        oof[name] = np.full(len(rows), np.nan)

        def fitted(idx, family=family, x=x):
            est = estimator(family)
            wt = (
                weights(labels[idx], levels[idx])
                if weights_by_cell
                else np.ones(len(idx))
            )
            est.fit(x[idx], labels[idx], **{est.steps[-1][0] + "__sample_weight": wt})
            return est

        for tr, va in folds:
            oof[name][va] = fitted(tr).predict_proba(x[va])[:, 1]
        if fit_all:
            full[name] = (rep, fitted(np.arange(len(rows))))
    return full, oof, ledger


def get_scores(models, rows):
    return {
        k: est.predict_proba(matrix(rows, rep))[:, 1]
        for k, (rep, est) in models.items()
    }


def static_recipes(scores):
    r = dict(scores)
    r["tree_boost"] = (r["all_tree"] + r["all_boost"]) / 2
    r["ratios_ensemble"] = (r["all_tree"] + r["identity_ratios"] + r["all_boost"]) / 3
    return r


def native_recipes(scores, static):
    r = dict(scores)
    r["transfer_static"] = static
    http = (r["http20"] + r["http_context"] + r["http_tree"]) / 3
    r["http_ensemble"] = http
    for w in (0.35, 0.55, 0.75):
        r["static_http_" + str(w)] = w * static + (1 - w) * http
        r["all_modalities_" + str(w)] = w * static + (1 - w) * (
            0.50 * http + 0.30 * r["joint_extended"] + 0.20 * r["visual"]
        )
    r["local_joint_blend"] = (
        0.4 * r["joint_extended"] + 0.4 * http + 0.2 * r["native_dom"]
    )
    return r


def choose(rows, scores):
    y = np.array([r["label"] for r in rows])
    lv = np.array([stratum(r["features"]["dom"][0]) for r in rows])
    cells = {
        (c, s): (y == c) & (lv == s)
        for c in (0, 1)
        for s in ("simple", "middle", "complex")
    }
    records = []
    best = {}
    for name, p in scores.items():
        for t in np.arange(0.25, 0.801, 0.025):
            pred = p >= t
            rates = {k: np.mean((pred == y)[v]) for k, v in cells.items() if v.any()}
            spec = rates[0, "simple"]
            sens = rates[1, "complex"]
            utility = 0.40 * spec + 0.32 * sens + 0.28 * np.mean(list(rates.values()))
            rank = (
                min(spec, sens) >= 0.55,
                utility,
                -np.mean((p - y) ** 2),
                -abs(0.5 - t),
            )
            records.append(
                {
                    "method": name,
                    "threshold": float(t),
                    "objective": utility,
                    "simple_specificity": spec,
                    "complex_sensitivity": sens,
                }
            )
            if name not in best or rank > best[name][0]:
                best[name] = (rank, float(t))
    return best, records


def select(best, eligible):
    return max(eligible, key=lambda k: best[k][0])


def train(static, native, previous, output):
    rows = [r for r in read_rows(static) if r["partition"] == "train"]
    cap = [
        r
        for r in read_rows(native)
        if r["partition"] == "train" and usable([r], MODS)[0] and "sem" in r
    ]
    if {r["group"] for r in rows} & {r["domain_sha256"] for r in cap}:
        raise ValueError("source overlap")
    _, old = read_bundle(previous)
    sm, so, sledger = fit_group(rows, STATIC_SPECS, False)
    ss = static_recipes(so)
    sb, slog = choose(rows, ss)
    sk = select(
        sb,
        [
            "all_tree",
            "all_boost",
            "all_linear",
            "identity_ratios",
            "ratios_ensemble",
            "tree_boost",
            "legacy_features",
        ],
    )
    nm, no, nledger = fit_group(cap, NATIVE_SPECS, True)
    transferred = static_recipes(get_scores(sm, cap))[
        sk
    ]  # entire source cohort is domain-disjoint from cap
    nr = native_recipes(no, transferred)
    nb, nlog = choose(cap, nr)
    fusion_keys = [
        k for k in nr if k.startswith(("all_modalities", "static_http", "local_joint"))
    ] + ["joint_extended"]
    nk = select(nb, fusion_keys)
    hk = select(nb, ["http20", "http42", "http_context", "http_tree", "http_ensemble"])
    bundle = {
        "previous": old,
        "static": sm,
        "native": nm,
        "static_key": sk,
        "native_key": nk,
        "http_key": hk,
        "static_cuts": {k: v[1] for k, v in sb.items()},
        "native_cuts": {k: v[1] for k, v in nb.items()},
        "version": "journal-dev-1",
    }
    output.mkdir()
    joblib.dump(bundle, output / "bundle.joblib", compress=3)
    write_json(
        output / "freeze.json",
        {
            "static_model": sk,
            "native_fusion": nk,
            "http_model": hk,
            "static_threshold": sb[sk][1],
            "native_threshold": nb[nk][1],
            "http_threshold": nb[hk][1],
            "static_n": len(rows),
            "native_n": len(cap),
            "static_input_sha": sha(static),
            "native_input_sha": sha(native),
            "bundle_sha256": sha(output / "bundle.joblib"),
            "independent_test_evaluations": 0,
        },
    )
    for name, ls, log in [("static", sledger, slog), ("native", nledger, nlog)]:
        pd.DataFrame(ls).to_csv(output / (name + "_folds.csv"), index=False)
        pd.DataFrame(log).to_csv(output / (name + "_selection.csv"), index=False)


def inference_rows(rows):
    if any(r.get("partition") == "test" for r in rows):
        raise ValueError("independent test forbidden")
    for r in rows:
        for name, width in (("sem", len(SEMANTIC_NAMES)), ("net", len(HTTP_NAMES))):
            if name not in r:
                continue
            values = r[name]
            if len(values) != width or any(
                v is not None and (type(v) not in (float, int) or not np.isfinite(v))
                for v in values
            ):
                raise ValueError("invalid supplemental feature vector")
    return [dict(r, partition="inference") for r in rows]


def predict(bundle, rows, policy="research_candidate"):
    if policy not in ("research_candidate", "guarded"):
        raise ValueError("unknown policy")
    rows = inference_rows(rows)
    validate(rows)
    oldp, oldt = infer(bundle["previous"], rows)
    score = oldp.copy()
    cuts = np.broadcast_to(oldt, len(rows)).copy()
    route = np.repeat("previous_availability_fallback", len(rows)).astype(object)

    def copy_into(indices, values, t, tag):
        score[indices] = values
        cuts[indices] = t
        route[indices] = tag

    static = [
        i for i, r in enumerate(rows) if "sem" in r and usable([r], ("url", "dom"))[0]
    ]
    if static:
        sr = [rows[i] for i in static]
        key = bundle["static_key"]
        val = static_recipes(get_scores(bundle["static"], sr))[key]
        copy_into(static, val, bundle["static_cuts"][key], "url_dom")
        native = [
            i for i in range(len(sr)) if "net" in sr[i] and usable([sr[i]], MODS)[0]
        ]
        if native:
            nr = [sr[i] for i in native]
            key = bundle["native_key"]
            nv = native_recipes(get_scores(bundle["native"], nr), val[native])[key]
            copy_into(
                [static[i] for i in native],
                nv,
                bundle["native_cuts"][key],
                "native_fusion",
            )
    if policy == "guarded":
        full = usable(rows, MODS)
        score[full] = oldp[full]
        cuts[full] = np.broadcast_to(oldt, len(rows))[full]
        route[full] = "retained_v31_full_capture"
    return score, cuts, route


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("static", "native", "previous", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    train(**vars(p.parse_args()))
