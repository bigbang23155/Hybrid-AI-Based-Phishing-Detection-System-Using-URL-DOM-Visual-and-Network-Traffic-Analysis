"""Threshold-independent diagnostics on the already frozen development predictions."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

from research.submission_v3.pipeline import read_rows

from .evaluate import ci, counts, rates
from .model import estimator, matrix


def run(static, temporal, blend):
    native = pd.read_csv(temporal / "model/predictions.csv")
    tr, va = (
        read_rows(temporal / (part + ".jsonl")) for part in ("train", "validation")
    )
    fit = estimator("lr").fit(matrix(tr, "size"), [r["label"] for r in tr])
    v = fit.predict_proba(matrix(va, "size"))[:, 1]
    size = pd.DataFrame(
        {
            "model": "size_only",
            "label": [r["label"] for r in va],
            "score": v,
            "prediction": v >= 0.5,
        }
    )
    native = pd.concat([native, size], ignore_index=True)
    base = pd.read_csv(static / "predictions.csv")
    base = base[base.setting == "training_oof"]
    output = []
    for cohort, data in (
        ("native_temporal", native),
        ("native_blend_comparators", pd.read_csv(blend / "predictions.csv")),
        ("static_public", base),
    ):
        for name, rows in data.groupby("model"):
            truth = rows.label.to_numpy()
            scores = rows.score.to_numpy()
            cm = counts(truth, rows.prediction.to_numpy()).sum(0)
            tn, fp, fn, tp = cm
            l, h = ci(tp, tp + fp)
            output.append(
                {
                    "cohort": cohort,
                    "model": name,
                    "n": len(truth),
                    "positive_fraction": np.mean(truth),
                    "auroc": roc_auc_score(truth, scores),
                    "average_precision": average_precision_score(truth, scores),
                    "brier": brier_score_loss(truth, scores),
                    "precision_low": l,
                    "precision_high": h,
                    **rates(cm),
                }
            )
    pd.DataFrame(output).to_csv(blend / "ranking_and_precision.csv", index=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for a in ("static", "temporal", "blend"):
        p.add_argument("--" + a, type=Path, required=True)
    run(**vars(p.parse_args()))
