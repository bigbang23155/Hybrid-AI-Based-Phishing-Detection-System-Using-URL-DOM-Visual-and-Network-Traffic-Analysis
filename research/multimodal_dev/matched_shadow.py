"""Run the development-only, one-sided simple-page correction on a saved capture."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np

from research.full_model_v2.features import FEATURES
from research.submission_v3.pipeline import read_rows
from .features import HTTP_NAMES, SEMANTIC_NAMES
from .model import matrix
from .predict import record
from .public_fit import SPECS
from .visual_complement import centered


def load_bundle(folder):
    meta = json.loads((folder / "manifest.json").read_text())
    for filename, digest in meta["files"].items():
        if hashlib.sha256((folder / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Digest mismatch for {filename}")
    witness = json.loads((folder / "model.json").read_text())
    return (
        joblib.load(folder / "frozen_heads.joblib"),
        witness,
        joblib.load(folder / "native_transfer.joblib"),
        meta["alpha"],
    )


def predict(row, bundle):
    heads, witness, transfer, alpha = bundle
    registry = row.get("features", {})
    answer = {"id": row.get("id"), "status": "insufficient_evidence"}
    for key, names in FEATURES.items():
        vector = registry.get(key) or []
        if len(vector) != len(names) or not any(x is not None for x in vector):
            return answer
    sem, net = row.get("sem") or [], row.get("net") or []
    if len(sem) != len(SEMANTIC_NAMES) or len(net) != len(HTTP_NAMES):
        return answer
    specs = {
        "static_context": "extended",
        "external_visual": "visual",
        **{k: SPECS[k][0] for k in ("dom", "joint", "http20", "http54", "http54_tree")},
    }
    scores = {
        k: model.predict_proba(matrix([row], specs[k]))[0, 1]
        for k, model in heads.items()
        if k in specs
    }
    http = np.mean([scores[k] for k in ("http20", "http54", "http54_tree")])
    base = 0.25 * scores["static_context"] + 0.75 * (
        0.4 * scores["joint"] + 0.4 * http + 0.2 * scores["dom"]
    )
    old = float(
        0.85 * centered(base, 0.45) + 0.15 * centered(scores["external_visual"], 0.4)
    )
    answer.update(
        status="frozen",
        frozen_margin=old,
        shadow_margin=old,
        frozen_prediction=int(old >= 0),
        shadow_prediction=int(old >= 0),
    )
    count = registry["dom"][FEATURES["dom"].index("tag_count")]
    signals = np.array([sem[SEMANTIC_NAMES.index(k)] for k in witness["names"]], float)
    if (
        old < 0
        or count is None
        or count >= 199.5
        or not np.isfinite(signals).all()
        or not any(x is not None for x in net)
    ):
        return answer
    z = (signals - witness["means"]) / witness["scales"]
    witness_score = 1 / (
        1 + np.exp(-np.clip(z @ witness["coef"] + witness["offset"], -40, 40))
    )
    scale = 0.55 if base >= 0.45 else 0.45
    static_part = 0.85 * 0.25 * (scores["static_context"] - 0.45) / scale
    http_part = 0.85 * 0.30 * (http - 0.45) / scale
    x = np.array([[witness_score, *signals, *net, old, static_part, http_part]], float)
    candidate = (1 - alpha) * old + alpha * (2 * transfer.predict_proba(x)[0, 1] - 1)
    guarded = float(min(old, candidate))
    answer.update(
        status="shadow", shadow_margin=guarded, shadow_prediction=int(guarded >= 0)
    )
    return answer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--capture", type=Path)
    group.add_argument("--records", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    bundle = load_bundle(args.bundle)
    rows = (
        read_rows(args.records)
        if args.records
        else [record(None, capture=args.capture)]
    )
    with args.output.open("x") as stream:
        for row in rows:
            print(json.dumps(predict(row, bundle), allow_nan=False), file=stream)


if __name__ == "__main__":
    main()
