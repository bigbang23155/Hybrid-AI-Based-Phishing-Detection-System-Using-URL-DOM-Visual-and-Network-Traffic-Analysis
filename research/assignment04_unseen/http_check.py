"""Second historical HTTP replay; drop previously used or linked domains/templates/images."""

from pathlib import Path
from collections import Counter
import json, joblib
from subjects import R, P, B, read, key, ranked, rank_keys
from evidence import surface, glimpse
from native import four_score
from research.full_model_v2.features import visual_features, FEATURES
from research.full_model_v2.prepare import image_hash
from learner import score, history_vector
from routing import decision
from train_replay import report_csv


def main():
    root = R.parent / "acquisition/combined_captures"
    ranks = rank_keys()
    heads = joblib.load(B / "bundle/frozen_heads.joblib")
    candidate = joblib.load(R / "release/model/unseen.joblib")
    prev = read(P / "cohort.jsonl") + read(P / "native.jsonl")
    ds = {r["domain"] for r in prev}
    t = {r["template"] for r in prev}
    dh = {int(r["dhash"], 16) for r in prev if r.get("dhash")}
    for f in (P / "native").glob("*/screenshot.png"):
        try:
            dh.add(image_hash(f.read_bytes()))
        except (ValueError, OSError):
            pass
    out = []
    skip = Counter()
    for row in json.loads((root / "records.json").read_text()):
        folder = root / row["id"]
        r = surface((folder / "dom.html").read_text("utf-8-sig"), row["final_url"])
        if not (folder / "screenshot.png").exists():
            skip["incomplete_four"] += 1
            continue
        png = (folder / "screenshot.png").read_bytes()
        h = image_hash(png)
        if (
            r["domain"] in ds
            or r["template"] in t
            or any((i ^ h).bit_count() <= 4 for i in dh)
        ):
            skip["linked"] += 1
            continue
        ds.add(r["domain"])
        t.add(r["template"])
        dh.add(h)
        full, http = four_score(folder, heads)
        full = (full + 1) / 2
        active = r["login"] and not ranked(r["domain"], ranks)
        parts = {}
        if active:
            src = visual_features(png)
            r["global_pixels"] = [src[k] for k in FEATURES["visual"]]
            r["visual"] = glimpse(png)[0]
            # History unavailable at offline entry by default. This holdout checks routing with that modality missing.
            r["history"] = history_vector(r, [None, None], "20190101000000")[0]
            parts = score(candidate, r)
        result = decision(parts.get("selected", full), parts.get("two_views"), full)
        out.append(
            dict(
                id=key(row["id"])[:22],
                group=key(r["domain"]),
                y=row["label"],
                eligible=active,
                label_source=row["label_source"],
                http_score=http,
                frozen_four=full,
                **result,
            )
        )
    if out:
        report_csv(R / "release/results/additional_http.csv", out)
    print(
        "input",
        len(json.loads((root / "records.json").read_text())),
        "kept",
        len(out),
        "eligible",
        sum(r["eligible"] for r in out),
        "skips",
        dict(skip),
        flush=True,
    )


if __name__ == "__main__":
    main()
