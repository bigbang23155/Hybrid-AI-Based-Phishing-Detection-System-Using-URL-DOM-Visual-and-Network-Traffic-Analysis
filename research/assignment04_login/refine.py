"""Fit the high-resolution screen/origin correction; choose cutoffs exclusively inside training folds."""

from pathlib import Path
import csv, json, sys
import numpy as np, joblib
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import roc_auc_score
from model import splits, apply, centered
from evaluate import read, write, pair, outcomes

STRATA = ["identity", "history", "other"]
FAMILIES = (
    "binding_lr",
    "binding_trees",
    "paired_binding",
    "paired_deep",
    "no_rank_paired",
)


def feats(r, name):
    bind = list(r["binding"]["bind"])
    if name == "no_rank_paired":
        bind = bind[:-3]
    if name == "paired_deep":
        return [r["frozen"], *bind, *r["embedding"]]
    return [r["frozen"], *bind]


def stratum(r, name):
    s = r["binding"]["stratum"]
    return "other" if s == "history" and name == "no_rank_paired" else s


def train(rs, name):
    x = np.array([feats(r, name) for r in rs])
    y = np.array([r["y"] for r in rs])
    scaler = StandardScaler().fit(x)
    z = scaler.transform(x)
    keys = [(r["source"], r["y"]) for r in rs]
    cnt = {k: keys.count(k) for k in set(keys)}
    ws = np.array([1 / max(12, cnt[k]) for k in keys])
    ws *= len(ws) / ws.sum()
    xx = np.column_stack([z, np.ones(len(rs))])
    if "paired" in name:
        by = {r["id"]: i for i, r in enumerate(rs)}
        pairs = pair(rs)
        if pairs:
            delta = np.stack([z[by[p["phish"]]] - z[by[p["normal"]]] for p in pairs])
            diff = np.column_stack([delta, np.zeros(len(delta))])
            xx = np.vstack([xx, diff, -diff])
            y = np.r_[y, np.ones(len(delta)), np.zeros(len(delta))]
            ws = np.r_[ws, np.ones(2 * len(delta))]
    if name == "binding_trees":
        m = ExtraTreesClassifier(
            n_estimators=220,
            min_samples_leaf=4,
            max_features=0.75,
            random_state=494,
            n_jobs=1,
        )
    else:
        m = LogisticRegression(
            C=0.055 if name == "paired_deep" else 0.45,
            fit_intercept=False,
            random_state=494,
            max_iter=1500,
        )
    return scaler, m.fit(xx, y, sample_weight=ws)


def predict(bundle, rs, name):
    z = bundle[0].transform([feats(r, name) for r in rs])
    return bundle[1].predict_proba(np.column_stack([z, np.ones(len(rs))]))[:, 1]


def cutoffs(values, rows, name):
    tables = {}
    for st in STRATA:
        idx = [
            i
            for i, r in enumerate(rows)
            if r["binding"]["gate"]
            and stratum(r, name) == st
            and r["frozen"] >= 0.4
            and r["y"] == 1
        ]
        cap = 0.65 if st == "identity" else 0.5 if st == "history" else 0.25
        # Sparse strata inherit a train-only conservative guard.
        if len(idx) < 4:
            cap = min(cap, 0.23)
        tables[st] = min([cap, *[float(values[i]) for i in idx]])
    return tables


def corrected(r, p, cuts, name):
    return apply(dict(r, gate=r["binding"]["gate"]), p, cuts[stratum(r, name)])


def run(folder, out):
    data = read(folder)
    binding = json.loads((folder / "binding.json").read_text())
    for r in data:
        r["binding"] = binding[r["id"]]
    fitting = [r for r in data if r["split"] == "fit"]
    fold = splits(fitting)
    y = np.array([r["y"] for r in fitting])
    table = []
    for name in FAMILIES:
        oof = np.full(len(y), np.nan)
        for t, v in fold:
            m = train([fitting[i] for i in t], name)
            oof[v] = predict(m, [fitting[i] for i in v], name)
        cuts = cutoffs(oof, fitting, name)
        changed = np.array(
            [
                r["frozen"] >= 0.4 and corrected(r, v, cuts, name) < 0
                for r, v in zip(fitting, oof)
            ]
        )
        table.append(
            dict(
                family=name,
                cuts=cuts,
                saved=int(sum(changed & (y == 0))),
                lost=int(sum(changed & (y == 1))),
                auc=float(roc_auc_score(y, oof)),
            )
        )
    # Frozen fit-only choice; no_rank is an ablation.
    selected = max(
        [s for s in table if s["family"] != "no_rank_paired"],
        key=lambda r: (-r["lost"], r["saved"], r["auc"]),
    )
    chosen = {
        "origin_detail": selected,
        "origin_no_rank": next(v for v in table if v["family"] == "no_rank_paired"),
    }
    cases = {
        r["id"]: dict(
            id=r["id"],
            pair=r["pair"],
            split=r["split"],
            source=r["source"],
            y=r["y"],
            stratum=r["binding"]["stratum"],
            visible=r["binding"]["visible"],
            prior_ranked=r["binding"]["ranked"],
            frozen=centered(r["frozen"], 0.4),
        )
        for r in data
    }
    packages = {}
    for arm, setup in chosen.items():
        name = setup["family"]
        fitted = train(fitting, name)
        packages[arm] = dict(model=fitted, **setup)
        values = predict(fitted, data, name)
        for r, v in zip(data, values):
            cases[r["id"]][arm] = corrected(r, v, setup["cuts"], name)
    base = {
        r["id"]: r
        for r in csv.DictReader((folder / "predictions.csv").open(encoding="utf-8-sig"))
    }
    for k, r in cases.items():
        for arm in ("pixels_strict", "origin_strict"):
            r[arm] = float(base[k][arm])
    metrics = []

    def report(tag, items):
        for arm in (
            "frozen",
            "pixels_strict",
            "origin_strict",
            "origin_no_rank",
            "origin_detail",
        ):
            metrics.append(dict(panel=tag, policy=arm, **outcomes(items, arm)))

    for s in ["original", "fresh", "LNU", "project"]:
        items = [d for d in cases.values() if d["split"] == s]
        report(s, items)
        for source in sorted({r["source"] for r in items}):
            report(s + "_" + source, [r for r in items if r["source"] == source])
        for col in ["visible", "prior_ranked"]:
            for flag in (False, True):
                report(
                    s + "_" + col + "_" + str(flag),
                    [r for r in items if r[col] == flag],
                )
    pairs = pair([r for r in data if r["split"] == "fresh"])
    report("fresh_matched", [cases[p[k]] for p in pairs for k in ("normal", "phish")])
    write(out / "highres_predictions.csv", list(cases.values()))
    write(out / "highres_metrics.csv", metrics)
    joblib.dump(packages, out / "highres_heads.joblib", compress=3)
    (out / "highres_selection.json").write_text(
        json.dumps(dict(search=table, best=selected), indent=2)
    )


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
