"""Refit only the complete-capture heads with the previously diagnosed cases."""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.full_model_v2.model import MODS, usable
from research.submission_v3.pipeline import read_rows, write_json
from research.submission_v3.release import sha

from .model import (
    NATIVE_SPECS,
    SEED,
    choose,
    fit_group,
    get_scores,
    native_recipes,
    select,
    static_recipes,
)
from .predict import load_model


def run(first, native, output):
    b = load_model(first)
    rows = read_rows(native)
    rows = [
        r
        for r in rows
        if r["partition"] in ("train", "diagnostic")
        and "sem" in r
        and usable([r], MODS)[0]
    ]
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("duplicate case")
    seeds = [SEED, SEED + 7, SEED + 31]
    runs = []
    ledger = []
    static = static_recipes(get_scores(b["static"], rows))[b["static_key"]]
    for i, seed in enumerate(seeds):
        heads, vals, folds = fit_group(
            rows, NATIVE_SPECS, True, seed=seed, stratify_cells=True, fit_all=i == 0
        )
        if i == 0:
            b["native"] = heads
        runs.append(native_recipes(vals, static))
        ledger.extend(dict(r, seed=seed) for r in folds)
    means = {k: np.mean([v[k] for v in runs], axis=0) for k in runs[0]}
    best, stats = choose(rows, means)
    nk = select(
        best,
        [
            k
            for k in means
            if k.startswith(("all_modalities", "static_http", "local_joint"))
        ]
        + ["joint_extended"],
    )
    hk = select(
        best, ["http20", "http42", "http_context", "http_tree", "http_ensemble"]
    )
    b.update(
        native_key=nk,
        http_key=hk,
        native_cuts={k: v[1] for k, v in best.items()},
        version="journal-dev-1.1",
    )
    output.mkdir()
    joblib.dump(b, output / "bundle.joblib", compress=3)
    write_json(
        output / "freeze.json",
        {
            "static_model": b["static_key"],
            "static_threshold": b["static_cuts"][b["static_key"]],
            "static_n": json.loads((first / "freeze.json").read_text())["static_n"],
            "native_n": len(rows),
            "previous_diagnostic_rows": sum(
                r["partition"] == "diagnostic" for r in rows
            ),
            "native_fusion": nk,
            "http_model": hk,
            "native_threshold": b["native_cuts"][nk],
            "http_threshold": b["native_cuts"][hk],
            "seeds": seeds,
            "parent_bundle_sha256": sha(first / "bundle.joblib"),
            "bundle_sha256": sha(output / "bundle.joblib"),
            "independent_test_evaluations": 0,
        },
    )
    pd.DataFrame(ledger).to_csv(output / "native_folds.csv", index=False)
    pd.DataFrame(stats).to_csv(output / "native_selection.csv", index=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("first", "native", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    run(**vars(p.parse_args()))
