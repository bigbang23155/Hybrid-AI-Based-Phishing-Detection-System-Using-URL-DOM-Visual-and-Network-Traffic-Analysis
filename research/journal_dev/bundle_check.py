"""Verify the scored models and index a downloadable development bundle."""

import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd

from research.full_model_v2.features import FEATURES
from research.submission_v3.pipeline import read_rows

from .public_predict import emit_scores


def run(root):
    static = root / "static"
    temporal = root / "temporal"
    visual = root / "visual"
    lexical = root / "lexical"
    blend = root / "blend"
    checks = {}
    http_rows = pd.read_csv(root / "http/predictions.csv")
    audit = pd.read_csv(root / "visual_complement/predictions.csv")
    for kind, folder in [
        ("homepage", root / "homepage"),
        ("complex", root / "complex"),
    ]:
        source = read_rows(folder / "control_features.jsonl")
        got = {
            r["id"]: r
            for r in emit_scores(
                source, static, temporal, blend, lexical, visual, True, root / "http"
            )
        }
        rows = audit[
            (audit.model == "source_fusion_plus_visual_margin") & audit.case.isin(got)
        ]
        for item in rows.itertuples():
            r = got[item.case]
            if r["route"] != "source_fusion_plus_visual_margin":
                raise ValueError("incorrect full-capture route")
            head = r["models"][r["route"]]
            if (
                head["prediction"] != item.prediction
                or abs(head["score"] - item.score) > 1e-10
            ):
                raise ValueError("full replay mismatch")
        chosen = http_rows[
            (http_rows.model == "selected_http") & http_rows.id.isin(got)
        ]
        for item in chosen.itertuples():
            a = got[item.id]["models"]["selected_http"]
            if (
                a["prediction"] != item.prediction
                or abs(a["score"] - item.score) > 1e-10
            ):
                raise ValueError("HTTP policy replay mismatch")
        checks[kind + "_http"] = len(chosen)
        checks[kind] = len(rows)
    old = pd.read_csv(lexical / "predictions.csv")
    want = old[old.model == "multisource_url"].iloc[0]
    inp = next(r for r in read_rows(lexical / "cohort.jsonl") if r["id"] == want.id)
    fs = {m: [None] * len(names) for m, names in FEATURES.items()}
    fs["url"] = inp["features"]
    r = {"id": inp["id"], "partition": "inference", "features": fs}
    lexical_got = next(emit_scores([r], static, lexical=lexical))
    x = lexical_got["models"]["multisource_url"]
    if abs(x["score"] - want.score) > 1e-10 or x["prediction"] != want.prediction:
        raise ValueError("URL-only replay mismatch")
    empty = {
        "id": "software-fixture-empty",
        "partition": "inference",
        "features": {m: [None] * len(names) for m, names in FEATURES.items()},
    }
    if (
        next(emit_scores([empty], static, temporal, blend, lexical, visual, True))[
            "route"
        ]
        != "abstain"
    ):
        raise ValueError("missing evidence must abstain")
    checks.update(
        url_only_replayed=True, empty_abstains=True, reserved_test_evaluations=0
    )
    (root / "replay_receipt.json").write_text(json.dumps(checks, indent=2))
    items = {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.name != "SHA256.json"
    }
    (root / "SHA256.json").write_text(json.dumps(items, indent=2))
    print("BUNDLE_REPLAY", json.dumps(checks))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    run(parser.parse_args().root)
