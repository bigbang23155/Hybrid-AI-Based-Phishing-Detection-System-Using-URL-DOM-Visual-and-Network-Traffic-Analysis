"""Offline inference from registered vectors, saved HTML or a same-scan capture."""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np

from phishing_url.url_cleaning import registered_domain
from research.submission_v3.challenge import digest
from research.full_model_v2.features import (
    FEATURES,
    http_features,
    url_features,
    vector,
    visual_features,
)
from research.full_model_v2.prepare import SCHEMA
from research.submission_v3.pipeline import read_rows
from research.submission_v3.release import sha

from .features import static_vectors, traffic
from .model import predict


def record(url, markup=None, capture=None):
    features = {m: [None] * len(ns) for m, ns in FEATURES.items()}
    if capture:
        uid = capture.name
        scan = json.loads((capture / "result.json").read_bytes())
        if scan["task"]["uuid"] != uid:
            raise ValueError("capture folder must match its scan identifier")
        start, end = scan["task"]["url"], scan["page"]["url"]
        dom_path = capture / "dom.html"
        markup = (
            dom_path.read_text(encoding="utf-8-sig") if dom_path.is_file() else None
        )
        features["http"] = vector("http", http_features(scan))
        image_path = capture / "screenshot.png"
        if image_path.is_file():
            features["visual"] = vector(
                "visual", visual_features(image_path.read_bytes())
            )
    else:
        uid = "offline-input"
        start = end = url
    from research.full_model_v2.inference import input_record

    input_record(start, "")
    features["url"] = vector("url", url_features(start))
    r = {"schema": SCHEMA, "id": uid, "partition": "inference", "features": features}
    if markup is not None and markup.strip():
        _, features["dom"], r["sem"], _, _, _ = static_vectors(markup, end)
    if capture:
        r["net"] = traffic(scan)
        r["domain_sha256"] = digest(registered_domain(end))
        r["submitted_sha256"] = digest(registered_domain(start))
    return r


def load_model(path):
    spec = json.loads((path / "freeze.json").read_text())
    if sha(path / "bundle.joblib") != spec["bundle_sha256"]:
        raise ValueError("model digest mismatch")
    return joblib.load(path / "bundle.joblib")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    src = p.add_mutually_exclusive_group(required=True)
    for k in ("records", "capture"):
        src.add_argument("--" + k, type=Path)
    src.add_argument("--url")
    p.add_argument("--html", type=Path)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument(
        "--policy",
        choices=["research_candidate", "guarded"],
        default="research_candidate",
    )
    a = p.parse_args()
    if a.html and not a.url:
        p.error("--html requires --url")
    rs = (
        read_rows(a.records)
        if a.records
        else [record(a.url, a.html.read_text() if a.html else None, a.capture)]
    )
    s, t, route = predict(load_model(a.model), rs, a.policy)
    with a.output.open("x") as fp:
        for r, v, c, k in zip(rs, s, t, route):
            fp.write(
                json.dumps(
                    {
                        "id": r["id"],
                        "score": float(v) if np.isfinite(v) else None,
                        "threshold": float(c),
                        "prediction": int(v >= c) if np.isfinite(v) else None,
                        "route": k,
                    },
                    allow_nan=False,
                )
                + "\n"
            )
