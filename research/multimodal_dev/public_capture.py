"""Build a group-disjoint paired replication from existing public scans."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.prepare import image_hash
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import run
from research.urlscan_v1.client import Client

from .cohort import Duplicates
from .commercial_controls import build
from .native import enrich

WINDOWS = {
    "train": "date:[2026-10-30 TO 2026-11-12]",
    "validation": "date:[2026-11-16 TO 2026-11-28]",
}


def entry(conf):
    return json.loads(gzip.decompress(base64.b64decode(conf["fingerprints_gzip_b64"])))


def capture(source, work, output):
    work.mkdir()
    output.mkdir()
    original = json.loads(
        Path("research/multimodal_dev/topup_request.json").read_bytes()
    )
    original_entry = entry(original)
    domain_filter = set(original_entry["domains"])
    contents = set(original_entry["content"])
    templates = set(original_entry["templates"])
    images = set(original_entry["images"])
    base_frame = entry(
        json.loads(Path("research/multimodal_dev/native_request.json").read_bytes())
    )
    institutions = sorted(
        base_frame["official_gov_domains"],
        key=lambda d: digest("institutions-494:" + d),
    )[:920]
    build(
        source,
        Path("research/multimodal_dev/topup_request.json"),
        work / "controls.json",
    )
    commerce = entry(json.loads((work / "controls.json").read_bytes()))[
        "official_gov_domains"
    ]
    fingerprint = Duplicates()
    api_key = os.environ.pop("URLSCAN_API_KEY")
    intake = {}
    for split, window in WINDOWS.items():
        config = dict(original)
        frame = dict(original_entry)
        frame.update(
            domains=sorted(domain_filter),
            content=sorted(contents),
            templates=sorted(templates),
            images=sorted(images),
            official_gov_domains=sorted(set(institutions + commerce)),
        )
        compressed = gzip.compress(json.dumps(frame, sort_keys=True).encode(), mtime=0)
        config.update(
            protocol="a04-public-temporal-v1",
            window=window,
            homepage_roots=commerce,
            sha256=hashlib.sha256(compressed).hexdigest(),
            fingerprints_gzip_b64=base64.b64encode(compressed).decode(),
        )
        req = work / (split + "-request.json")
        req.write_text(json.dumps(config))
        folder = work / split
        run(req, folder, Client(api_key, request_limit=360, interval=1.5, attempts=2))
        receipt = json.loads((folder / "receipt.json").read_bytes())
        if receipt["stop"] in ("rate_limited", "retry_deferred") or any(
            "rate_limit" in k for k in receipt["screening"]
        ):
            raise RuntimeError("archive rate limit; stop the two-window collection")
        retained = []
        rejected = 0
        for line in (folder / "records.jsonl").read_text().splitlines():
            r = json.loads(line)
            case = folder / r["id"]
            for file, key in [
                ("dom.html", "html_sha256"),
                ("screenshot.png", "image_sha256"),
                ("result.json", "result_sha256"),
            ]:
                if hashlib.sha256((case / file).read_bytes()).hexdigest() != r[key]:
                    raise ValueError("artifact digest mismatch")
            scan = json.loads((case / "result.json").read_bytes())
            enrich(r, (case / "dom.html").read_text(encoding="utf-8-sig"), scan)
            date = r["captured_at"][:10]
            if not window[6:16] <= date <= window[20:30]:
                raise ValueError("capture outside assigned window")
            domains = {r["domain_sha256"], r["submitted_sha256"]}
            pic = image_hash((case / "screenshot.png").read_bytes())
            if (
                domains & domain_filter
                or r["html_sha256"] in contents
                or r["template_sha256"] in templates
                or any((v ^ pic).bit_count() <= 4 for v in images)
                or (r["visible_hash"] and r["visible_hash"] in fingerprint.visible)
                or fingerprint.near(r["sketch"], r["struct_size"])
            ):
                rejected += 1
                continue
            domain_filter.update(domains)
            contents.add(r["html_sha256"])
            templates.add(r["template_sha256"])
            images.add(pic)
            fingerprint.add(r["visible_hash"], r["sketch"], r["struct_size"])
            final = registered_domain(scan["page"]["url"])
            r["sector"] = (
                "phishing_feed"
                if r["label"]
                else "publisher_homepage"
                if final in commerce
                else "government"
                if final.endswith(".gov")
                else "academic"
            )
            r["id"] = digest("public-replication:" + r["id"])
            r["partition"] = split
            retained.append(
                {
                    k: r[k]
                    for k in (
                        "id",
                        "group",
                        "partition",
                        "features",
                        "sem",
                        "net",
                        "stratum",
                        "sector",
                        "label",
                        "label_source",
                        "captured_at",
                        "html_sha256",
                        "template_sha256",
                        "image_sha256",
                        "result_sha256",
                    )
                }
            )
        with (output / (split + ".jsonl")).open("w") as f:
            for row in retained:
                f.write(json.dumps(row, allow_nan=False) + "\n")
        intake[split] = dict(
            window=window,
            received=sum(receipt["counts"].values()),
            retained=len(retained),
            duplicates=rejected,
            requests=receipt["requests"],
            stop=receipt["stop"],
            label_counts={
                str(i): sum(r["label"] == i for r in retained) for i in (0, 1)
            },
        )
        print("WINDOW_COUNTS", split, json.dumps(intake[split]), flush=True)
    (output / "intake.json").write_text(json.dumps(intake, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ("source", "work", "output"):
        p.add_argument("--" + arg, required=True, type=Path)
    capture(**vars(p.parse_args()))
