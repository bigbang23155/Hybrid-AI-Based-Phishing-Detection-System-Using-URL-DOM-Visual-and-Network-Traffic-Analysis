"""Combine disjoint positive and benign-control batches with their frozen per-row scores."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from research.full_model_v2.model import validate

from .audit import export
from .pipeline import read_rows, write_json
from .release import read_bundle


def run(records, audits, release, output):
    if len(records) != len(audits):
        raise ValueError("one verified audit per input")
    spec, _ = read_bundle(release)
    rows = []
    frames = []
    for path, audit in zip(records, audits):
        part = read_rows(path)
        receipt = json.loads((audit / "verification.json").read_text())
        if (
            receipt["model_sha256"] != spec["model_sha256"]
            or receipt["captures"] != len(part)
            or not receipt["all_feature_vectors_recomputed"]
        ):
            raise ValueError("unverified batch")
        df = pd.read_csv(audit / "predictions.csv")
        actual = {r["id"]: (r["label"], r["group"]) for r in part}
        if set(df.id) != set(actual) or any(
            actual[r.id] != (r.label, r.group) for r in df.itertuples()
        ):
            raise ValueError("score record mismatch")
        frames.append(df)
        rows.extend(part)
    validate(rows)
    if len({r["group"] for r in rows}) != len(rows) or any(
        r["partition"] != "validation" for r in rows
    ):
        raise ValueError("confirmation grouping")
    combined = pd.concat(frames, ignore_index=True)
    methods = {}
    for name, g in combined.groupby("method"):
        if len(g) != len(rows):
            raise ValueError("method coverage mismatch")
        g = g.set_index("id", verify_integrity=True).loc[[r["id"] for r in rows]]
        np.testing.assert_array_equal(g.score >= g.threshold, g.prediction)
        methods[name] = (g.score.to_numpy(), g.threshold.to_numpy())
    output.mkdir()
    export(
        output,
        rows,
        methods,
        "native_confirmation",
        dom="corrected_dom",
        fused="corrected_fusion",
    )
    write_json(
        output / "verification.json",
        {
            "captures": len(rows),
            "constituent_sizes": [len(read_rows(x)) for x in records],
            "distinct_groups": len(rows),
            "model_sha256": spec["model_sha256"],
            "score_source": "unchanged per-row scores from disjoint development challenge batches",
            "test_evaluations": 0,
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ("records", "audits"):
        p.add_argument("--" + arg, type=Path, nargs="+", required=True)
    for arg in ("release", "output"):
        p.add_argument("--" + arg, type=Path, required=True)
    run(**vars(p.parse_args()))
