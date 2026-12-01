"""Matched learner with/without the 34 new URL/DOM context variables."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from research.submission_v3.pipeline import read_rows, write_json
from research.submission_v3.release import sha

from .evaluate import SEED, counts, rates
from .model import choose, fit_group, get_scores
from .predict import load_model


def run(static, release, output):
    rows = read_rows(static)
    tr = [r for r in rows if r["partition"] == "train"]
    va = [r for r in rows if r["partition"] == "validation"]
    specs = {"before": ("ud", "hgb"), "after": ("extended", "hgb")}
    models, oof, _ = fit_group(tr, specs, False)
    best, _log = choose(tr, oof)
    pred = get_scores(models, va)
    actual = get_scores({"after": load_model(release)["static"]["all_boost"]}, va)[
        "after"
    ]
    np.testing.assert_allclose(actual, pred["after"], rtol=0, atol=1e-12)
    y = np.array([r["label"] for r in va])
    rows = []
    stats = []
    intervals = []
    output.mkdir()
    for threshold, cs in [
        ("same_0.5", {"before": 0.5, "after": 0.5}),
        ("own_training_oof", {k: v[1] for k, v in best.items()}),
    ]:
        pair = {}
        for k, v in pred.items():
            cl = v >= cs[k]
            cm = counts(y, cl)
            pair[k] = cm
            stats.append(
                dict(
                    criterion=threshold,
                    model=k,
                    n=len(va),
                    threshold=cs[k],
                    **rates(cm.sum(0)),
                    brier=np.mean((v - y) ** 2),
                )
            )
            for r, s, p in zip(va, v, cl):
                rows.append(
                    {
                        "criterion": threshold,
                        "model": k,
                        "id": r["id"],
                        "label": r["label"],
                        "score": s,
                        "prediction": int(p),
                        "threshold": cs[k],
                    }
                )
        if len({r["group"] for r in va}) != len(va):
            raise ValueError("distinct domains required")
        draw = np.random.default_rng(SEED).integers(0, len(va), size=(3000, len(va)))
        a, b = pair["after"], pair["before"]
        ar, br = rates(a[draw].sum(1)), rates(b[draw].sum(1))
        for k in ("f1", "fpr", "recall", "accuracy"):
            lo, hi = np.nanquantile(ar[k] - br[k], [0.025, 0.975])
            intervals.append(
                {
                    "criterion": threshold,
                    "metric": k,
                    "delta": rates(a.sum(0))[k] - rates(b.sum(0))[k],
                    "ci_low": lo,
                    "ci_high": hi,
                }
            )
    pd.DataFrame(rows).to_csv(output / "predictions.csv", index=False)
    pd.DataFrame(stats).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(intervals).to_csv(output / "paired_ci.csv", index=False)
    write_json(
        output / "receipt.json",
        {
            "learner": "HistGradientBoostingClassifier",
            "training_rows": len(tr),
            "held_domains": len(va),
            "features_before": 71,
            "features_after": 105,
            "identical_folds": True,
            "identical_parameters": True,
            "extended_refit_matches_frozen_head": True,
            "model_sha256": sha(release / "bundle.joblib"),
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("static", "release", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    run(**vars(p.parse_args()))
