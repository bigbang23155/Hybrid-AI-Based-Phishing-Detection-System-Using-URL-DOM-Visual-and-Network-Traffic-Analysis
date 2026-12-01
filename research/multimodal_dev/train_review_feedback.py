"""Grouped development-only fitting of an optional correction on fixed component scores."""

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .review_feedback import HEADS, NAMES, probability

SEED = 4941130
CUTS = (0.35, 0.45, 0.5, 0.55, 0.65)
FAMILIES = ("frozen", "scores_lr", "context_lr", "context_trees")


def table(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def fit(rows, family):
    width = len(HEADS) if family in ("scores_lr", "frozen") else len(NAMES)
    meta = {"family": family, "n_features": width, "feature_names": list(NAMES)}
    if family == "frozen":
        return None, meta
    if family not in FAMILIES:
        raise ValueError("Unrecognized candidate family")
    y = np.asarray([r["y"] for r in rows])
    if set(y) != {0, 1}:
        raise ValueError("Both training labels are required")
    X = np.asarray([r["x"][:width] for r in rows], dtype=float)
    imputer = SimpleImputer(
        strategy="median", add_indicator=True, keep_empty_features=True
    )
    if family == "context_trees":
        model = make_pipeline(
            imputer,
            ExtraTreesClassifier(
                n_estimators=180,
                max_depth=5,
                min_samples_leaf=4,
                max_features=0.8,
                random_state=SEED,
                n_jobs=1,
            ),
        )
    else:
        model = make_pipeline(
            imputer,
            StandardScaler(),
            LogisticRegression(C=0.22, max_iter=1500, random_state=SEED),
        )
    groups = Counter(r["group"] for r in rows)
    cells = Counter((r["y"], r["complexity"]) for r in rows)
    weights = np.asarray(
        [
            (2 if r["pool"] == "manual_fit" else 1)
            / np.sqrt(cells[(r["y"], r["complexity"])])
            / groups[r["group"]]
            for r in rows
        ]
    )
    weights /= weights.mean()
    model.fit(X, y, **{model.steps[-1][0] + "__sample_weight": weights})
    return model, meta


def score(model, rows):
    return probability(model, [r["x"] for r in rows])


def objective(rows, pred):
    y = np.array([r["y"] for r in rows])
    strata = np.array([r["complexity"] for r in rows])
    correct = pred == y
    groups = Counter(r["group"] for r in rows)
    wt = np.array([1 / groups[r["group"]] for r in rows])

    def mean(ix):
        return np.average(correct[ix], weights=wt[ix])

    class_bal = np.mean([mean(y == v) for v in (0, 1)])
    cells = [mean((y == v) & (strata == s)) for v, s in sorted(set(zip(y, strata)))]
    return (class_bal + np.mean(cells)) / 2


def select(rows, families):
    labels = np.asarray([r["y"] for r in rows])
    groups = np.asarray([r["group"] for r in rows])
    folds = list(
        StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(
            labels, labels, groups
        )
    )
    predictions = {}
    records = []
    fold_ids = np.full(len(rows), -1)
    for family in families:
        oof = np.full(len(rows), np.nan)
        for fold, (tr, va) in enumerate(folds):
            assert set(groups[tr]).isdisjoint(groups[va])
            model = fit([rows[i] for i in tr], family)
            oof[va] = score(model, [rows[i] for i in va])
            fold_ids[va] = fold
        if not np.isfinite(oof).all():
            raise ValueError("Incomplete OOF predictions")
        predictions[family] = oof
        for cut in (0.5,) if family == "frozen" else CUTS:
            records.append(
                dict(
                    family=family,
                    cutoff=cut,
                    selection_score=objective(rows, oof >= cut),
                )
            )

    def rank(r):
        return (
            r["selection_score"],
            -abs(r["cutoff"] - 0.5),
            -FAMILIES.index(r["family"]),
            -r["cutoff"],
        )

    return sorted(records, key=rank, reverse=True), predictions, fold_ids


def train(data, output):
    design = json.loads(data.read_text())
    if design["features"] != list(NAMES):
        raise ValueError("Feature order mismatch")
    if any(
        r["pool"]
        not in {
            "old_fit",
            "first_fit",
            "manual_fit",
            "ordinary",
            "hard",
            "remainder",
            "manual_external",
            "manual_unresolved",
        }
        for r in design["rows"]
    ):
        raise ValueError("Unrecognized development input")
    tr = [r for r in design["rows"] if r["role"] == "fit"]
    if any(
        r["pool"] not in {"old_fit", "first_fit", "manual_fit"} or r["y"] not in (0, 1)
        for r in tr
    ):
        raise ValueError("Invalid training partition")
    held = [r for r in design["rows"] if r["role"] == "evaluation"]
    if len({r["case"] for r in design["rows"]}) != len(design["rows"]):
        raise ValueError("Duplicate development case ID")
    if {r["group"] for r in tr} & {r["group"] for r in held}:
        raise ValueError("A fitted group appears in evaluation")
    if any(r["pool"] not in {"ordinary", "hard", "remainder"} for r in held):
        raise ValueError("Invalid validation panel")
    output.mkdir(parents=True, exist_ok=False)
    ranking, oof, fold = select(tr, FAMILIES)
    winner = ranking[0]
    # Deliver the strongest trained challenger even when the unchanged baseline ranks first.
    chosen = next(r for r in ranking if r["family"] != "frozen")
    full, meta = fit(tr, chosen["family"])
    path = output / "correction.joblib"
    joblib.dump(full, path, compress=3)
    meta.update(
        cutoff=chosen["cutoff"],
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        seed=SEED,
        development_only=True,
        selection_winner=winner,
        training_rows=len(tr),
        training_groups=len({r["group"] for r in tr}),
        design_sha256=hashlib.sha256(data.read_bytes()).hexdigest(),
        component_digests=design["component_digests"],
        test_evaluations=0,
    )
    (output / "correction.json").write_text(json.dumps(meta, indent=2))
    table(output / "training_model_selection.csv", ranking)
    table(
        output / "training_oof_predictions.csv",
        [
            dict(
                case=r["case"],
                group=r["group"],
                pool=r["pool"],
                label=r["y"],
                fold=fold[i],
                **{k: float(v[i]) for k, v in oof.items()},
            )
            for i, r in enumerate(tr)
        ],
    )
    only_source = [r for r in tr if r["pool"] != "manual_fit"]
    source_ranking, _, _ = select(only_source, (chosen["family"],))
    control = fit(only_source, chosen["family"])
    control[1]["cutoff"] = source_ranking[0]["cutoff"]
    table(output / "source_only_selection.csv", source_ranking)
    pred = []
    for r in design["rows"]:
        if r["role"] == "exclude":
            continue
        row = {k: r[k] for k in ("case", "group", "pool", "role", "complexity", "y")}
        for name, (val, cutoff) in {
            "frozen": (
                (1 + r["x"][HEADS.index("source_fusion_plus_visual_margin")]) / 2,
                0.5,
            ),
            "candidate": (score((full, meta), [r])[0], meta["cutoff"]),
            "source_only": (score(control, [r])[0], control[1]["cutoff"]),
            "dom": (r["x"][HEADS.index("native_dom")], 0.5),
            "visual": (r["x"][HEADS.index("multisource_visual")], 0.4),
            "http54": (r["x"][HEADS.index("native_http54")], 0.5),
            "url": (r["x"][HEADS.index("native_url")], 0.5),
            "joint": (r["x"][HEADS.index("native_joint")], 0.5),
        }.items():
            row[name + "_score"] = float(val)
            row[name + "_prediction"] = int(val >= cutoff)
        pred.append(row)
    table(output / "development_predictions.csv", pred)
    print(
        "OOF winner",
        winner,
        "trained challenger",
        chosen,
        "source-only cut",
        source_ranking[0]["cutoff"],
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--design", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    train(args.design, args.output)
