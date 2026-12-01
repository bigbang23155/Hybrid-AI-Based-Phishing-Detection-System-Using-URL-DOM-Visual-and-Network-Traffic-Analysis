"""Replay frozen scores and compare real and masked modalities on matched cases."""

import argparse
import copy
import itertools
from pathlib import Path

import numpy as np
import pandas as pd

from research.full_model_v2.model import MODS, usable

from .audit import matched
from .pipeline import cohort_table, infer, read_rows, write_json
from .release import read_bundle


def run(old, supplement, release, output):
    output.mkdir()
    spec, bundle = read_bundle(release)
    original = [
        r
        for r in read_rows(old / "cohort/development.jsonl")
        if r["partition"] == "validation"
    ]
    separate = [r for r in read_rows(supplement) if r["partition"] == "validation"]
    df = pd.read_csv(release / "predictions.csv")
    ref, selected = (
        ("corrected_dom", "corrected_fusion")
        if "first_candidate" in bundle
        else ("routed_dom", "routed_fusion")
    )
    matched(df, ref, selected).to_csv(output / "paired_errors.csv", index=False)
    for cohort, rows in [
        ("original_validation", original),
        ("new_stratified_validation", separate),
    ]:
        s, t = infer(bundle, rows)
        recorded = (
            df.query(
                "cohort == @cohort and method == @bundle_default",
                local_dict={"cohort": cohort, "bundle_default": bundle["default"]},
            )
            .set_index("id")
            .loc[[r["id"] for r in rows]]
        )
        np.testing.assert_allclose(s, recorded.score, rtol=0, atol=1e-12)
        np.testing.assert_array_equal(s >= t, recorded.prediction)
    complete = [r for r, k in zip(original, usable(original, MODS)) if k]
    metrics = []
    outputs = []
    for flags in itertools.product((False, True), repeat=len(MODS)):
        keep = [m for m, active in zip(MODS, flags) if active]
        rows = copy.deepcopy(complete)
        for r in rows:
            for m in MODS:
                if m not in keep:
                    r["features"][m] = [None] * len(r["features"][m])
        methods = {k: infer(bundle, rows, k) for k in (ref, selected)}
        if not keep and any(np.isfinite(s).any() for s, t in methods.values()):
            raise ValueError("empty evidence produced prediction")
        table, detail = cohort_table(rows, methods, "+".join(keep) or "none")
        metrics += table
        outputs += detail
    pd.DataFrame(metrics).to_csv(output / "modality_masks.csv", index=False)
    pd.DataFrame(outputs).to_csv(output / "mask_predictions.csv", index=False)
    write_json(
        output / "receipt.json",
        {
            "model_sha256": spec["model_sha256"],
            "validation_predictions_replayed": len(original) + len(separate),
            "all_masks": 16,
            "complete_examples": len(complete),
            "stress_predictions": len(outputs),
            "test_evaluations": 0,
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("old", "supplement", "release", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    run(**vars(p.parse_args()))
