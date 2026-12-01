"""Rebuild a public-only static training artifact for independent reproduction."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.submission_v3.pipeline import read_rows

from .cohort import ingest
from .evaluate import counts, rates
from .fetch import fetch
from .model import SEED, choose, fit_group, get_scores

SPECS = {
    "url": ("url", "lr"),
    "dom": ("dom", "et"),
    "legacy71": ("ud", "hgb"),
    "context105": ("extended", "hgb"),
}


def build(shards, output):
    fetch(shards)
    ingest(shards, None, None, output)
    all_rows = read_rows(output / "rows.jsonl")
    tr = [r for r in all_rows if r["partition"] == "train"]
    val = [r for r in all_rows if r["partition"] == "validation"]
    if set(r["group"] for r in tr) & set(r["group"] for r in val):
        raise ValueError("cross-partition group")
    fitted, oof, folds = fit_group(tr, SPECS, False)
    best, _ = choose(tr, oof)
    thresholds = {k: float(v[1]) for k, v in best.items()}
    joblib.dump(
        {"heads": fitted, "thresholds": thresholds},
        output / "static_heads.joblib",
        compress=3,
    )
    preds = get_scores(fitted, val)
    retry = get_scores(joblib.load(output / "static_heads.joblib")["heads"], val)
    y = np.array([r["label"] for r in val])
    summary = []
    predictions = []
    for m, s in preds.items():
        np.testing.assert_allclose(s, retry[m], rtol=0, atol=1e-12)
        for mode, t in (("training_oof", thresholds[m]), ("common_0.5", 0.5)):
            c = s >= t
            cm = counts(y, c).sum(0)
            result = {
                "model": m,
                "setting": mode,
                "threshold": t,
                "n": len(y),
                "tn": int(cm[0]),
                "fp": int(cm[1]),
                "fn": int(cm[2]),
                "tp": int(cm[3]),
                **{k: float(v) for k, v in rates(cm).items()},
            }
            summary.append(result)
            if m in ("legacy71", "context105"):
                print("STATIC_METRIC", json.dumps(result))
            for r, p, dec in zip(val, s, c):
                predictions.append(
                    {
                        "id": r["id"],
                        "group": r["group"],
                        "label": r["label"],
                        "stratum": r["stratum"],
                        "model": m,
                        "setting": mode,
                        "score": p,
                        "threshold": t,
                        "prediction": int(dec),
                    }
                )
    pd.DataFrame(summary).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(predictions).to_csv(output / "predictions.csv", index=False)
    pd.DataFrame(folds).to_csv(output / "folds.csv", index=False)
    draw = np.random.default_rng(SEED).integers(0, len(y), (3000, len(y)))
    stats = {}
    for m in ("legacy71", "context105"):
        cm = counts(y, preds[m] >= 0.5)
        stats[m] = rates(cm[draw].sum(1))["f1"]
    delta = stats["context105"] - stats["legacy71"]
    selected = preds["context105"] >= thresholds["context105"]
    info = {
        "training": len(tr),
        "validation": len(val),
        "weights_sha256": hashlib.sha256(
            (output / "static_heads.joblib").read_bytes()
        ).hexdigest(),
        "dataset_sha256": hashlib.sha256(
            (output / "rows.jsonl").read_bytes()
        ).hexdigest(),
        "fixed_threshold_f1_difference_ci": np.quantile(delta, [0.025, 0.975]).tolist(),
        "history": "public digest registry; private historical near-template sketches unavailable",
        "model_replay": True,
        "test_evaluations": 0,
    }
    for cell, label in (("simple", 0), ("complex", 1)):
        ix = np.array([r["stratum"] == cell and r["label"] == label for r in val])
        info[cell] = {"n": int(ix.sum()), "errors": int((selected[ix] != label).sum())}
    (output / "manifest.json").write_text(json.dumps(info, indent=2))
    print("STATIC_RECEIPT", json.dumps(info))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ("shards", "output"):
        p.add_argument("--" + arg, type=Path, required=True)
    build(**vars(p.parse_args()))
