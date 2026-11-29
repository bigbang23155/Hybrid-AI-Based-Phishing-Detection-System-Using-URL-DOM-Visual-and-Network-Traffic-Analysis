"""Trace hard-page decisions back to observed evidence and prepare blinded simple-page IDs."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

import pandas as pd

from research.full_model_v2.features import FEATURES
from research.submission_v3.challenge import digest
from research.submission_v3.pipeline import read_rows

from .features import SEMANTIC_NAMES


def diagnose(root):
    output = root / "hard_page_diagnostics"
    output.mkdir()
    decisions = pd.read_csv(root / "visual_complement/predictions.csv")
    chosen = decisions[decisions.model == "source_fusion_plus_visual_margin"].set_index(
        "case"
    )
    source = []
    for folder in ("homepage", "complex"):
        models = pd.read_csv(root / folder / "predictions.csv")
        models = models.pivot(index="case", columns="model", values="score")
        for r in read_rows(root / folder / "control_features.jsonl"):
            if r["id"] not in chosen.index:
                continue
            dom = dict(zip(FEATURES["dom"], r["features"]["dom"]))
            semantic = dict(zip(SEMANTIC_NAMES, r["sem"]))
            prediction = int(chosen.loc[r["id"], "prediction"])
            row = {
                "id": r["id"],
                "group": r["group"],
                "label": r["label"],
                "stratum": r["stratum"],
                "source": folder,
                "image_sha256": r["image_sha256"],
                "prediction": prediction,
                "error": int(prediction != r["label"]),
                "tags": dom["tag_count"],
                "forms": dom["form_count"],
                "password_fields": dom["password_input_count"],
                "credential_prompt_with_field": semantic[
                    "credential_prompt_with_field"
                ],
                "external_sensitive_form": semantic["sensitive_form_external"],
                "requests": r["features"]["http"][0],
                "visual_margin": chosen.loc[r["id"], "score"],
            }
            for k in (
                "dom",
                "http20",
                "http42",
                "http54",
                "visual",
                "static_context105",
                "tuned_cross_source_fusion",
            ):
                row[k + "_score"] = models.loc[r["id"], k]
            source.append(row)
    d = pd.DataFrame(source)
    d.to_csv(output / "case_evidence_and_scores.csv", index=False)
    summary = []
    for (label, level), g in d.groupby(["label", "stratum"]):
        err = g[g.error == 1]
        info = {
            "label": int(label),
            "stratum": level,
            "n": len(g),
            "errors": len(err),
            "errors_without_forms": int((err.forms == 0).sum()),
            "errors_without_password_fields": int((err.password_fields == 0).sum()),
            "errors_with_external_sensitive_form": int(
                (err.external_sensitive_form > 0).sum()
            ),
            "median_tags": float(g.tags.median()),
            "median_requests": float(g.requests.median()),
        }
        summary.append(info)
        print("HARD_TRACE", json.dumps(info))
    pd.DataFrame(summary).to_csv(output / "error_profiles.csv", index=False)
    simple = [
        (r["id"], r["image_sha256"], r["label"], "homepage")
        for r in read_rows(root / "homepage/control_features.jsonl")
        if r["stratum"] == "simple"
    ]
    simple.extend(
        (r["id"], r["image_sha256"], r["label"], "temporal")
        for r in read_rows(root / "temporal/validation.jsonl")
        if r["stratum"] == "simple"
    )
    if len({s[1] for s in simple}) != len(simple):
        raise ValueError("duplicate review image")
    simple.sort(key=lambda s: digest("simple-review-order:" + s[0]))
    review = []
    key = []
    for uid, pic, lab, cohort in simple:
        token = digest("simple-challenge-review:" + uid)[:14]
        review.append(
            {
                "review_id": token,
                "image_sha256": pic,
                "image": "images/" + token + ".png",
                "decision": "",
                "evidence": "",
                "capture_quality": "",
                "confidence": "",
            }
        )
        key.append(
            {
                "review_id": token,
                "analyst_case": uid,
                "study_label": lab,
                "cohort": cohort,
            }
        )
    pd.DataFrame(review).to_csv(output / "simple_review_index.csv", index=False)
    pd.DataFrame(key).to_csv(output / "analyst_key_separate.csv", index=False)
    print("SIMPLE_QUEUE", len(review))
    manifest = root / "SHA256.json"
    sums = json.loads(manifest.read_text())
    for p in output.iterdir():
        sums[p.relative_to(root).as_posix()] = hashlib.sha256(
            p.read_bytes()
        ).hexdigest()
    for n, h in sums.items():
        if hashlib.sha256((root / n).read_bytes()).hexdigest() != h:
            raise ValueError("bundle checksum mismatch")
    manifest.write_text(json.dumps(sums, indent=2))


def materialize(index, raw, output):
    table = pd.read_csv(index)
    targets = {r.image_sha256: r.review_id for r in table.itertuples()}
    files = {}
    for directory in raw:
        for path in directory.rglob("screenshot.png"):
            h = hashlib.sha256(path.read_bytes()).hexdigest()
            if h in targets:
                files[h] = path
    if set(files) != set(targets):
        raise ValueError("a required archived screenshot is missing")
    images = output / "images"
    images.mkdir(parents=True)
    for h, path in files.items():
        shutil.copyfile(path, images / (targets[h] + ".png"))
    table.drop(columns="image_sha256").to_csv(output / "review.csv", index=False)
    (output / "instructions.txt").write_text(
        "Each reviewer works independently from archived evidence. Record phishing, benign or insufficient evidence. "
        "Record the observation and confidence, retain both answers, then adjudicate differences.\n"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    c = p.add_subparsers(dest="action", required=True)
    c.add_parser("diagnose").add_argument("root", type=Path)
    m = c.add_parser("materialize")
    m.add_argument("--index", type=Path, required=True)
    m.add_argument("--raw", type=Path, nargs="+", required=True)
    m.add_argument("--output", type=Path, required=True)
    args = vars(p.parse_args())
    action = args.pop("action")
    (diagnose if action == "diagnose" else materialize)(**args)
