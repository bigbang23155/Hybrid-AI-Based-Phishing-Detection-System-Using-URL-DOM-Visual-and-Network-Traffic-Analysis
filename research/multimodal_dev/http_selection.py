"""Choose an HTTP block and learner on repeated training folds, then audit its errors."""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from research.submission_v3.pipeline import read_rows

from .evaluate import ci, counts, rates
from .model import SEED, estimator, matrix
from .public_fit import SPECS

HTTP = ("http20", "http42", "http54", "http54_tree")
RECIPES = {k: [k] for k in HTTP}
RECIPES.update(
    {"42lr_54tree": ["http42", "http54_tree"], "20lr_54tree": ["http20", "http54_tree"]}
)


def probability(heads, rows, components):
    scores = [
        heads[k].predict_proba(matrix(rows, SPECS[k][0]))[:, 1] for k in components
    ]
    return np.mean(scores, axis=0)


def run(native, negative, positive, output):
    tr = read_rows(native / "train.jsonl")
    y = np.asarray([r["label"] for r in tr])
    groups = np.asarray([r["group"] for r in tr])
    strata = np.asarray([r["stratum"] for r in tr])
    oof = {k: [] for k in HTTP}
    for seed in (SEED, SEED + 7, SEED + 31):
        round_scores = {k: np.full(len(y), np.nan) for k in HTTP}
        cv = StratifiedGroupKFold(5, shuffle=True, random_state=seed)
        for ti, hi in cv.split(y, y, groups):
            fit_rows = [tr[i] for i in ti]
            held = [tr[i] for i in hi]
            for k in HTTP:
                rep, family = SPECS[k]
                m = estimator(family).fit(matrix(fit_rows, rep), y[ti])
                round_scores[k][hi] = m.predict_proba(matrix(held, rep))[:, 1]
        for k, v in round_scores.items():
            if not np.isfinite(v).all():
                raise ValueError("incomplete HTTP out-of-fold scores")
            oof[k].append(v)
    means = {k: np.mean(v, axis=0) for k, v in oof.items()}
    best = None
    selections = []
    for name, components in RECIPES.items():
        v = np.mean([means[k] for k in components], axis=0)
        for cut in (0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65, 0.7):
            correct = (v >= cut) == y
            by_cell = [
                correct[m].mean()
                for label in (0, 1)
                for cell in ("simple", "middle", "complex")
                if (m := (y == label) & (strata == cell)).any()
            ]
            objective = (
                min(correct[y == 0].mean(), correct[y == 1].mean()),
                np.mean(by_cell),
                correct.mean(),
                -abs(cut - 0.5),
                -len(components),
            )
            selections.append(
                {
                    "recipe": name,
                    "cut": cut,
                    "minimum_sensitivity_specificity": objective[0],
                    "macro_cells": objective[1],
                    "accuracy": objective[2],
                }
            )
            if best is None or objective > best[0]:
                best = (objective, name, cut)
    _, recipe, cut = best
    output.mkdir()
    valid = read_rows(native / "validation.jsonl")
    collection = {
        "temporal": valid,
        "homepage": read_rows(negative / "control_features.jsonl"),
        "complex_phishing": read_rows(positive / "control_features.jsonl"),
    }
    weights = joblib.load(native / "model/heads.joblib")
    decision = {
        "recipe": recipe,
        "components": RECIPES[recipe],
        "training_cut": cut,
        "training_domains": len(tr),
        "native_weights_sha256": json.loads(
            (native / "model/manifest.json").read_bytes()
        )["weights_sha256"],
        "test_evaluations": 0,
    }
    (output / "http_policy.json").write_text(json.dumps(decision, indent=2))
    print("HTTP_POLICY", json.dumps(decision))
    summary = []
    predictions = []
    for name, rows in collection.items():
        truth = np.array([r["label"] for r in rows])
        for model, components, t in [(k, [k], 0.5) for k in HTTP] + [
            ("selected_http", RECIPES[recipe], cut)
        ]:
            v = probability(weights, rows, components)
            d = v >= t
            cm = counts(truth, d).sum(0)
            rec = {
                "cohort": name,
                "model": model,
                "n": len(rows),
                "tn": int(cm[0]),
                "fp": int(cm[1]),
                "fn": int(cm[2]),
                "tp": int(cm[3]),
                "accuracy": float((d == truth).mean()),
            }
            if name == "temporal":
                rec.update({k: float(x) for k, x in rates(cm).items()})
            else:
                n = int((d != truth).sum())
                lo, hi = ci(n, len(rows))
                rec.update(error_rate=n / len(rows), lo=lo, hi=hi)
            summary.append(rec)
            if model == "selected_http":
                print("HTTP_CHECK", json.dumps(rec))
            for r, s, flag in zip(rows, v, d):
                predictions.append(
                    {
                        "id": r["id"],
                        "cohort": name,
                        "group": r["group"],
                        "stratum": r["stratum"],
                        "label": r["label"],
                        "model": model,
                        "score": s,
                        "cut": t,
                        "prediction": int(flag),
                    }
                )
    for name, table in (
        ("metrics", summary),
        ("selection", selections),
        ("predictions", predictions),
    ):
        pd.DataFrame(table).to_csv(output / (name + ".csv"), index=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for n in ("native", "negative", "positive", "output"):
        p.add_argument("--" + n, type=Path, required=True)
    run(**vars(p.parse_args()))
