"""Calibrate full-coverage login decisions on source-stratified training folds."""

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score

FAMILIES = {
    "threshold": ["old"],
    "pixels": ["layout_lr", "layout_et", "deep_lr", "deep_et"],
    "origin": [
        "origin_lr",
        "origin_et",
        "joint_lr",
        "joint_et",
        "identity_conditioned",
    ],
}


def centered(p, cut):
    return (p - cut) / (1 - cut if p >= cut else cut) if 0 < cut < 1 else p - cut


def vector(r, name):
    pixel = [r["frozen"], *r["pixels"], *r["layout"]]
    embed = r.get("embedding", [])
    if name.startswith("layout"):
        return pixel
    if name.startswith("deep"):
        return [r["frozen"], *embed]
    origin = r["origin"]
    if name.startswith("origin"):
        return [r["frozen"], *origin]
    if name.startswith("joint"):
        return [r["frozen"], *origin, *r["layout"], *embed]
    if name == "identity_conditioned":
        return [r["frozen"], *origin]
    return [r["frozen"]]


def estimator(name, x, y, sources):
    if name == "old":
        return None
    if name.endswith("et"):
        clf = ExtraTreesClassifier(
            n_estimators=180,
            min_samples_leaf=4,
            max_features=0.60,
            random_state=494,
            n_jobs=1,
        )
    else:
        c = 0.05 if name.startswith(("deep", "joint", "layout")) else 0.5
        clf = make_pipeline(
            StandardScaler(), LogisticRegression(C=c, max_iter=2000, random_state=494)
        )
    keys = [(s, int(t)) for s, t in zip(sources, y)]
    counts = {k: keys.count(k) for k in set(keys)}
    w = np.array([1 / max(12, counts[k]) for k in keys])
    w *= len(w) / w.sum()
    if name.endswith("et"):
        clf.fit(x, y, sample_weight=w)
    else:
        clf.fit(x, y, logisticregression__sample_weight=w)
    return clf


def scores(m, name, x):
    if name == "old":
        return np.asarray(x)[:, 0]
    result = m.predict_proba(x)[:, 1]
    if name == "identity_conditioned":
        # An observed brand/website agreement can support a correction. Without agreement keep a non-clearing score.
        a = np.asarray(x)
        strong = (a[:, 4] > 0) | ((a[:, 2] > 0) & (a[:, 6] == 0))
        result = np.where(strong, result, 1.0)
    return result


def gate_row(r, name):
    if name == "old" or name.startswith(("layout", "deep")):
        return dict(r, gate=r["pixel_gate"])
    return r


def candidate_cut(values, rows, budget, name):
    old = np.array([r["frozen"] >= 0.4 and r["gate"] for r in rows])
    y = np.array([r["y"] for r in rows])
    sources = np.array([r["source"] for r in rows])
    limits = []
    for s in sorted(set(sources)):
        pos = np.sort(values[(sources == s) & old & (y == 1)])
        if len(pos):
            limits.append(pos[min(int(len(pos) * budget), len(pos) - 1)])
    return min(([0.90 if name == "old" else 0.65]) + limits)


def apply(r, score, cut):
    old = centered(r["frozen"], 0.4)
    if not r["gate"] or old < 0 or score >= cut:
        return old
    return centered(float(score), cut)


def splits(rows):
    rng = np.random.default_rng(494)
    assign = np.zeros(len(rows), int)
    for k in sorted({(r["source"], r["y"]) for r in rows}):
        ix = np.array([i for i, r in enumerate(rows) if (r["source"], r["y"]) == k])
        rng.shuffle(ix)
        assign[ix] = (np.arange(len(ix)) + rng.integers(4)) % 4
    return [(np.where(assign != j)[0], np.where(assign == j)[0]) for j in range(4)]


def fit(rows):
    folds = splits(rows)
    y = np.array([r["y"] for r in rows])
    src = np.array([r["source"] for r in rows])
    base = np.array([r["frozen"] >= 0.4 for r in rows])
    grid = []
    chosen = {}
    for branch, families in FAMILIES.items():
        candidates = {0.0: [], 0.02: []}
        for name in families:
            x = np.asarray([vector(r, name) for r in rows], float)
            oof = np.zeros(len(rows))
            for train, valid in folds:
                m = estimator(name, x[train], y[train], src[train])
                oof[valid] = scores(m, name, x[valid])
            auc = roc_auc_score(y, oof)
            for budget in candidates:
                gated = [gate_row(r, name) for r in rows]
                cut = float(candidate_cut(oof, gated, budget, name))
                new = np.array([apply(r, v, cut) >= 0 for r, v in zip(gated, oof)])
                rescued = base & ~new
                entry = dict(
                    branch=branch,
                    budget=budget,
                    family=name,
                    cut=cut,
                    benign_saved=int(sum(rescued & (y == 0))),
                    phish_lost=int(sum(rescued & (y == 1))),
                    auc=float(auc),
                )
                candidates[budget].append(entry)
                grid.append(entry)
        for budget, entries in candidates.items():
            win = max(
                entries, key=lambda v: (v["benign_saved"], -v["phish_lost"], v["auc"])
            )
            name = win["family"]
            x = np.asarray([vector(r, name) for r in rows], float)
            chosen[branch + ("_strict" if budget == 0 else "_relaxed")] = dict(
                **win, model=estimator(name, x, y, src)
            )
    return chosen, grid
