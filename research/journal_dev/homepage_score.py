"""Evaluate frozen public replication models on commercial/organization homepage controls."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.full_model_v2.prepare import image_hash
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import run
from research.submission_v3.pipeline import read_rows
from research.urlscan_v1.client import Client

from .blend import score_heads
from .cohort import Duplicates
from .commercial_controls import build
from .evaluate import ci
from .model import get_scores
from .native import enrich
from .public_fit import scores


def verify(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("unexpected upstream artifact digest")


def evaluate(
    source, static, temporal, policy, output, raw, kind="homepage", additional=None
):
    output.mkdir()
    sm = json.loads((static / "manifest.json").read_bytes())
    tm = json.loads((temporal / "model/manifest.json").read_bytes())
    verify(static / "static_heads.joblib", sm["weights_sha256"])
    verify(static / "rows.jsonl", sm["dataset_sha256"])
    verify(temporal / "model/heads.joblib", tm["weights_sha256"])
    models = joblib.load(temporal / "model/heads.joblib")
    sh = joblib.load(static / "static_heads.joblib")
    before = read_rows(static / "rows.jsonl")
    for split in ("train", "validation"):
        verify(temporal / (split + ".jsonl"), tm["input_sha256"][split])
        before += read_rows(temporal / (split + ".jsonl"))
    if additional:
        before += read_rows(additional)
    private = raw.parent
    cfg = private / "negative-index.json"
    build(source, Path("research/journal_dev/topup_request.json"), cfg, limit=7200)
    packet = json.loads(cfg.read_bytes())
    base = json.loads(
        gzip.decompress(base64.b64decode(packet["fingerprints_gzip_b64"]))
    )
    dom = set(base["domains"])
    contents = set(base["content"])
    templates = set(base["templates"])
    pix = set(base["images"])
    seen = Duplicates()
    previous_images = set()
    for r in before:
        dom.add(r["group"])
        contents.add(r["html_sha256"])
        templates.add(r["template_sha256"])
        if r.get("image_sha256"):
            previous_images.add(r["image_sha256"])
        if "image_phash" in r:
            pix.add(r["image_phash"])
        if "sketch" in r:
            seen.add(r.get("visible_hash"), r["sketch"], r["struct_size"])
    base.update(
        domains=sorted(dom),
        content=sorted(contents),
        templates=sorted(templates),
        images=sorted(pix),
        official_gov_domains=[
            r for r in base["official_gov_domains"] if digest(r) not in dom
        ],
    )
    buf = gzip.compress(json.dumps(base, sort_keys=True).encode(), mtime=0)
    packet.update(
        sha256=hashlib.sha256(buf).hexdigest(),
        fingerprints_gzip_b64=base64.b64encode(buf).decode(),
    )
    if kind == "complex":
        packet["protocol"] = "journal-positive-topup-v1"
        packet["starting_positive_cells"] = {"simple": 12, "middle": 12, "complex": 0}
    cfg.write_text(json.dumps(packet))
    run(
        cfg,
        raw,
        Client(
            os.environ.pop("URLSCAN_API_KEY"),
            request_limit=400 if kind == "homepage" else 360,
            interval=1.5,
            attempts=2,
        ),
    )
    accepted = []
    features = raw / "records.jsonl"
    for r in read_rows(features):
        folder = raw / r["id"]
        for f, k in [
            ("dom.html", "html_sha256"),
            ("result.json", "result_sha256"),
            ("screenshot.png", "image_sha256"),
        ]:
            verify(folder / f, r[k])
        scan = json.loads((folder / "result.json").read_bytes())
        enrich(r, (folder / "dom.html").read_text(encoding="utf-8-sig"), scan)
        img = image_hash((folder / "screenshot.png").read_bytes())
        if (
            r["group"] in dom
            or r["html_sha256"] in contents
            or r["template_sha256"] in templates
            or r["image_sha256"] in previous_images
            or any((img ^ v).bit_count() <= 4 for v in pix)
            or r["visible_hash"]
            and r["visible_hash"] in seen.visible
            or seen.near(r["sketch"], r["struct_size"])
        ):
            continue
        if kind == "homepage" and (
            r["label"] != 0
            or r["label_source"] != "uci_benign_homepage_archive_agreement"
        ):
            raise ValueError("invalid control provenance")
        if kind == "complex" and (
            r["label"] != 1
            or r["stratum"] != "complex"
            or r["label_source"] != "urlscan_phishing_verdict"
        ):
            raise ValueError("invalid complex phishing evidence")
        seen.add(r["visible_hash"], r["sketch"], r["struct_size"])
        dom.add(r["group"])
        contents.add(r["html_sha256"])
        templates.add(r["template_sha256"])
        pix.add(img)
        r["id"] = digest("confirmation-494:" + r["id"])
        r["partition"] = "development_controls"
        accepted.append(r)
    if not accepted:
        raise ValueError("no eligible observations for " + kind)
    with (output / "control_features.jsonl").open("w") as out:
        for r in accepted:
            out.write(json.dumps(r) + "\n")
    all_scores = scores(models, accepted)
    table = {m: (v, 0.5) for m, v in all_scores.items()}
    for m, v in get_scores(sh["heads"], accepted).items():
        table["static_" + m] = (v, sh["thresholds"][m])
    recipe = json.loads((policy / "policy.json").read_bytes())
    for m, v in score_heads(sh["heads"], models, accepted, recipe).items():
        table["tuned_" + m] = (v, recipe["thresholds"][m])
    predictions = []
    metrics = []
    for m, (v, cut) in table.items():
        for r, s in zip(accepted, v):
            predictions.append(
                {
                    "case": r["id"],
                    "group": r["group"],
                    "stratum": r["stratum"],
                    "model": m,
                    "label": r["label"],
                    "score": s,
                    "cut": cut,
                    "error": int(int(s >= cut) != r["label"]),
                }
            )
        for g in ("all", "simple", "middle", "complex"):
            mask = np.array([g == "all" or r["stratum"] == g for r in accepted])
            count = int(mask.sum())
            if not count:
                continue
            expected = int(kind == "complex")
            e = int(((v[mask] >= cut) != expected).sum())
            lo, hi = ci(e, count)
            rec = {
                "kind": kind,
                "model": m,
                "stratum": g,
                "n": count,
                "errors": e,
                "error_rate": e / count,
                "lo": lo,
                "hi": hi,
            }
            metrics.append(rec)
            if m in (
                "fusion",
                "dom",
                "http20",
                "http42",
                "http54",
                "static_context105",
                "tuned_cross_source_fusion",
            ):
                print("CONTROL_METRIC", json.dumps(rec))
    pd.DataFrame(metrics).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(predictions).to_csv(output / "predictions.csv", index=False)
    intake = json.loads((raw / "receipt.json").read_bytes())
    info = {
        "kind": kind,
        "received": sum(intake["counts"].values()),
        "retained": len(accepted),
        "requests": intake["requests"],
        "stop": intake["stop"],
        "static_weights": sm["weights_sha256"],
        "native_weights": tm["weights_sha256"],
        "possible_overlap_with_first_control_pilot": True,
        "independent_test_evaluations": 0,
    }
    (output / "receipt.json").write_text(json.dumps(info, indent=2))
    print("CONTROL_RECEIPT", json.dumps(info))


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    for arg in ("source", "static", "temporal", "policy", "output", "raw"):
        args.add_argument("--" + arg, type=Path, required=True)
    args.add_argument("--kind", choices=("homepage", "complex"), default="homepage")
    args.add_argument("--additional", type=Path)
    evaluate(**vars(args.parse_args()))
