"""Freeze a development selection, predict offline, or evaluate the reserved test once."""

import argparse
import hashlib
import json
import os
from pathlib import Path

import joblib
import numpy as np

from research.full_model_v2.inference import handler, input_record
from research.full_model_v2.model import validate

from .pipeline import cohort_table, infer, read_rows, write_json


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def freeze(release, old, supplement):
    decision = json.loads((release / "decision.json").read_text())
    if sha(release / "bundle.joblib") != decision["bundle_sha256"]:
        raise ValueError("bundle digest")
    locks = json.loads((old / "cohort/split_receipt.json").read_text())
    manifest = json.loads((old / "cohort/partition_manifest.json").read_text())
    test = [r for r in manifest if r["partition"] == "test"]
    dev = read_rows(old / "cohort/development.jsonl") + read_rows(supplement)
    validate(dev)
    groups = {r["group"] for r in dev}
    ids = {r["id"] for r in dev}
    protected = {r["id"]: r["group"] for r in test}
    if len(protected) != 25 or ids & set(protected) or groups & set(protected.values()):
        raise ValueError("partition leakage or unexpected size")
    spec = {
        "version": 3,
        "policy": decision["default"],
        "model_sha256": decision["bundle_sha256"],
        "holdout_sha256": locks["test_sha256"],
        "expected_test_groups": protected,
        "development_ids": sorted(ids),
        "development_groups": sorted(groups),
        "development_sha256": sha(old / "cohort/development.jsonl"),
        "supplement_sha256": sha(supplement),
        "locked_n": len(test),
    }
    with (release / "freeze.json").open("x") as fp:
        json.dump(spec, fp, sort_keys=True, indent=2)


def read_bundle(release):
    spec = json.loads((release / "freeze.json").read_text())
    if sha(release / "bundle.joblib") != spec["model_sha256"]:
        raise ValueError("frozen model differs")
    bundle = joblib.load(release / "bundle.joblib")
    if bundle["default"] != spec["policy"]:
        raise ValueError("policy differs")
    return spec, bundle


def predictions(rows, scores, thresholds, policy):
    return [
        {
            "id": r["id"],
            "score": float(s) if np.isfinite(s) else None,
            "threshold": float(t),
            "prediction": int(s >= t) if np.isfinite(s) else None,
            "policy": policy,
            "available_modalities": [
                m
                for m, values in r["features"].items()
                if any(v is not None for v in values)
            ],
        }
        for r, s, t in zip(rows, scores, np.broadcast_to(thresholds, len(rows)))
    ]


def formal(release, holdout):
    spec, bundle = read_bundle(release)
    if sha(holdout) != spec["holdout_sha256"]:
        raise ValueError("frozen test differs")
    output = release / "formal_test"
    output.mkdir(exist_ok=False)
    write_json(
        output / "started.json",
        {
            "holdout_sha256": spec["holdout_sha256"],
            "model_sha256": spec["model_sha256"],
            "freeze_sha256": sha(release / "freeze.json"),
        },
    )
    rows = read_rows(holdout)
    expected = spec["expected_test_groups"]
    if len(rows) != spec["locked_n"] or any(
        r["partition"] != "test"
        or type(r["label"]) is not int
        or r["label"] not in (0, 1)
        for r in rows
    ):
        raise ValueError("invalid holdout")
    if (
        {r["id"]: r["group"] for r in rows} != expected
        or len(expected) != len(rows)
        or set(expected) & set(spec["development_ids"])
        or set(expected.values()) & set(spec["development_groups"])
    ):
        raise ValueError("membership mismatch")
    inputs = [
        {
            "id": r["id"],
            "schema": r["schema"],
            "features": r["features"],
            "partition": "inference",
        }
        for r in rows
    ]
    scores, cuts = infer(bundle, inputs)
    out = predictions(inputs, scores, cuts, spec["policy"])
    table, _ = cohort_table(
        rows, {spec["policy"]: (scores, cuts)}, "final_independent_test"
    )
    report = {
        "test_evaluations": 1,
        "frozen_policy": spec["policy"],
        "metrics": table[0],
        "predictions": [dict(p, label=r["label"]) for p, r in zip(out, rows)],
    }
    write_json(output / "result.tmp", report)
    os.replace(output / "result.tmp", output / "result.json")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)
    for cmd, args in [
        ("freeze", ("release", "old", "supplement")),
        ("predict", ("release", "output")),
        ("serve", ("release",)),
        ("formal-test", ("release", "holdout")),
    ]:
        x = sub.add_parser(cmd)
        for name in args:
            x.add_argument("--" + name, type=Path, required=True)
        if cmd == "serve":
            x.add_argument("--port", type=int, default=8765)
        if cmd == "predict":
            group = x.add_mutually_exclusive_group(required=True)
            group.add_argument("--records", type=Path)
            group.add_argument("--url")
            x.add_argument("--html", type=Path)
            x.add_argument(
                "--policy",
                choices=[
                    "corrected_fusion",
                    "corrected_dom",
                    "routed_fusion",
                    "routed_dom",
                    "http",
                    "previous_dom",
                    "refit_dom",
                    "candidate_fusion",
                ],
            )
    a = p.parse_args()
    if a.action == "freeze":
        freeze(a.release, a.old, a.supplement)
    elif a.action == "formal-test":
        formal(a.release, a.holdout)
    elif a.action == "serve":
        from http.server import ThreadingHTTPServer

        _, bundle = read_bundle(a.release)

        def predict_batch(b, rows):
            scores, cuts = infer(b, rows)
            return predictions(rows, scores, cuts, b["default"])

        with ThreadingHTTPServer(
            ("127.0.0.1", a.port), handler(bundle, predict_batch)
        ) as server:
            server.serve_forever()
    else:
        if a.html and not a.url:
            p.error("--html requires --url")
        spec, bundle = read_bundle(a.release)
        rows = (
            read_rows(a.records)
            if a.records
            else [input_record(a.url, a.html.read_text() if a.html else "")]
        )
        s, t = infer(bundle, rows, a.policy)
        with a.output.open("x") as fp:
            json.dump(
                predictions(rows, s, t, a.policy or spec["policy"]),
                fp,
                indent=2,
                allow_nan=False,
            )
