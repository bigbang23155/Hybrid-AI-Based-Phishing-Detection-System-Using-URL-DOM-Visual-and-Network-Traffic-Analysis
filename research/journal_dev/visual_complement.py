"""Measure the added screenshot head's rescues and errors on the two hard-page strata."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.submission_v3.pipeline import read_rows

from .evaluate import ci
from .visual_replication import matrix

VISUAL_WEIGHT = 0.15


def centered(score, threshold):
    return np.where(
        score >= threshold,
        (score - threshold) / (1 - threshold),
        (score - threshold) / threshold,
    )


def augmented(base, base_cut, visual, visual_cut):
    return (1 - VISUAL_WEIGHT) * centered(base, base_cut) + VISUAL_WEIGHT * centered(
        visual, visual_cut
    )


def run(visual, negative, positive, output):
    output.mkdir()
    meta = json.loads((visual / "manifest.json").read_bytes())
    if (
        hashlib.sha256((visual / "visual_models.joblib").read_bytes()).hexdigest()
        != meta["weights_sha256"]
    ):
        raise ValueError("unexpected visual weights")
    models = joblib.load(visual / "visual_models.joblib")
    protected = read_rows(visual / "url_image_pairs.jsonl")
    blocked = {r["group"] for r in protected}
    pics = {r["image_sha256"] for r in protected}
    metric = []
    ledger = []
    pairs = []
    for lab, folder in ((0, negative), (1, positive)):
        src = read_rows(folder / "control_features.jsonl")
        rows = [
            r
            for r in src
            if r["group"] not in blocked and r["image_sha256"] not in pics
        ]
        if not rows:
            continue
        if any(r["label"] != lab for r in rows):
            raise ValueError("inconsistent challenge labels")
        old = pd.read_csv(folder / "predictions.csv")
        old = old.pivot(index="case", columns="model", values=["score", "cut"])
        ids = [r["id"] for r in rows]
        base = old.loc[ids, ("score", "tuned_cross_source_fusion")].to_numpy()
        base_cut = old.loc[ids, ("cut", "tuned_cross_source_fusion")].to_numpy()
        scores = {}
        for k, (m, t) in models.items():
            scores[k] = (m.predict_proba(matrix(rows, k))[:, 1], t)
        vs, t = scores["visual"]
        scores["native_visual"] = (old.loc[ids, ("score", "visual")].to_numpy(), 0.5)
        scores["source_fusion"] = (base, base_cut)
        scores["source_fusion_plus_visual_margin"] = (
            augmented(base, base_cut, vs, t),
            0.0,
        )
        original = base >= base_cut
        for k, (p, cut) in scores.items():
            decision = p >= cut
            for level in ("all", "simple", "middle", "complex"):
                mask = np.asarray(
                    [level == "all" or r["stratum"] == level for r in rows]
                )
                n = int(mask.sum())
                if not n:
                    continue
                err = int((decision[mask] != lab).sum())
                lo, hi = ci(err, n)
                rec = {
                    "kind": "complex_phishing" if lab else "homepage",
                    "stratum": level,
                    "model": k,
                    "n": n,
                    "errors": err,
                    "error_rate": err / n,
                    "low": lo,
                    "high": hi,
                }
                metric.append(rec)
                if level == "all":
                    print("HARD_VISUAL", json.dumps(rec))
            new = decision == lab
            prior = original == lab
            diff = {
                "label": lab,
                "method": k,
                "n": len(rows),
                "corrected": int((new & ~prior).sum()),
                "introduced": int((~new & prior).sum()),
                "both_wrong": int((~new & ~prior).sum()),
                "source_overlap_removed": len(src) - len(rows),
            }
            pairs.append(diff)
            if k == "source_fusion_plus_visual_margin":
                print("HARD_VISUAL_PAIR", json.dumps(diff))
            for r, v, d, c in zip(rows, p, decision, np.broadcast_to(cut, len(rows))):
                ledger.append(
                    {
                        "case": r["id"],
                        "group": r["group"],
                        "label": lab,
                        "stratum": r["stratum"],
                        "model": k,
                        "score": v,
                        "cutoff": c,
                        "prediction": int(d),
                    }
                )
    for name, table in (
        ("metrics", metric),
        ("predictions", ledger),
        ("paired_errors", pairs),
    ):
        pd.DataFrame(table).to_csv(output / (name + ".csv"), index=False)
    (output / "definition.json").write_text(
        json.dumps(
            {
                "visual_weight": VISUAL_WEIGHT,
                "output": "signed decision margin",
                "independent_test_evaluations": 0,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("visual", "negative", "positive", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    run(**vars(parser.parse_args()))
