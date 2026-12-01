"""Materialize a score-blind, complexity-matched reviewer packet offline."""

import argparse
import json
import shutil
from pathlib import Path
from urllib.parse import urljoin

import pandas as pd
from lxml import html

from research.submission_v3.challenge import digest
from research.submission_v3.pipeline import read_rows
from research.urlscan_v1.secure_store import seal_directory

from .features import resolve


def review(negative, positive, negative_raw, positive_raw, output):
    work = output / "private-review"
    blind = work / "packet"
    images = blind / "images"
    images.mkdir(parents=True)
    cells = []
    for data, raw in ((negative, negative_raw), (positive, positive_raw)):
        kept = {
            r["id"]
            for r in read_rows(data / "control_features.jsonl")
            if r["stratum"] == "complex"
        }
        valid = []
        for case in read_rows(raw / "records.jsonl"):
            if digest("confirmation-494:" + case["id"]) in kept:
                valid.append((case, raw))
        cells.append(
            sorted(valid, key=lambda x: digest("adjudicate-complex:" + x[0]["id"]))
        )
    per_label = min(8, len(cells[0]), len(cells[1]))
    selected = [pair for cell in cells for pair in cell[:per_label]]
    manifest = []
    key = []
    for case, directory in sorted(
        selected, key=lambda x: digest("blind-order:" + x[0]["id"])
    ):
        cid = case["id"]
        token = digest("blind-page:" + cid)[:14]
        folder = directory / cid
        scan = json.loads((folder / "result.json").read_bytes())
        final = scan["page"]["url"]
        doc = html.document_fromstring(
            (folder / "dom.html").read_bytes(), parser=html.HTMLParser(no_network=True)
        )
        bases = doc.xpath("//base[@href]/@href")
        base = urljoin(final, bases[0]) if bases and resolve(final, bases[0]) else final
        domains = set()
        for form in doc.xpath("//form"):
            target = (form.get("action") or "").strip()
            site = resolve(base, target) if target else resolve(final, final)
            if site:
                domains.add(site.replace(".", "[.]"))
        image = "images/" + token + ".png"
        shutil.copyfile(folder / "screenshot.png", blind / image)
        manifest.append(
            {
                "review_id": token,
                "image": image,
                "submitted_domain": resolve(
                    scan["task"]["url"], scan["task"]["url"]
                ).replace(".", "[.]"),
                "final_domain": resolve(final, final).replace(".", "[.]"),
                "declared_form_destinations": " | ".join(sorted(domains)),
                "decision": "",
                "evidence": "",
                "capture_quality": "",
                "confidence": "",
            }
        )
        key.append(
            {
                "review_id": token,
                "case": digest("confirmation-494:" + cid),
                "reference_label": case["label"],
            }
        )
    pd.DataFrame(manifest).to_csv(blind / "review.csv", index=False)
    (blind / "instructions.txt").write_text(
        "Give each reviewer an independent copy. Use the archived image and defanged domains offline. "
        "Record phishing, benign or insufficient evidence. Document the concrete observation and any incomplete capture. "
        "A credential field, institutional appearance or declared form target alone is insufficient. "
        "Preserve both independent judgments before adjudicating differences. Record unresolved cases.\n"
    )
    pd.DataFrame(key).to_csv(work / "analyst_key.csv", index=False)
    seal_directory(
        blind,
        output / "blinded-review.enc",
        Path("research/urlscan_v1/config/evidence-recipient.pem"),
    )
    seal_directory(
        work,
        output / "analyst-review.enc",
        Path("research/urlscan_v1/config/evidence-recipient.pem"),
    )
    receipt = {
        "sampled_per_class": per_label,
        "total": len(selected),
        "subgroup": "complex pages",
        "human_judgments": 0,
        "labels_changed": 0,
        "reference_labels_visible_in_blind_packet": False,
    }
    (output / "review_receipt.json").write_text(json.dumps(receipt, indent=2))
    print("REVIEW_RECEIPT", json.dumps(receipt))


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    for n in ("negative", "positive", "negative-raw", "positive-raw", "output"):
        args.add_argument("--" + n, type=Path, required=True)
    review(**vars(args.parse_args()))
