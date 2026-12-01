"""Select score-blind unsigned commercial/organization homepage controls from UCI."""

import argparse
import base64
import csv
import gzip
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from phishing_url.url_cleaning import registered_domain
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import is_control_home

UCI_SHA = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"


def build(source, index, output, limit=3600):
    if hashlib.sha256(source.read_bytes()).hexdigest() != UCI_SHA:
        raise ValueError("unexpected UCI data revision")
    config = json.loads(index.read_text())
    chunk = base64.b64decode(config["fingerprints_gzip_b64"])
    if hashlib.sha256(chunk).hexdigest() != config["sha256"]:
        raise ValueError("invalid input index")
    entry = json.loads(gzip.decompress(chunk))
    known = set(entry["domains"])
    candidates, positive = set(), set()
    with source.open(encoding="utf-8-sig", newline="") as fp:
        for row in csv.DictReader(fp):
            u = row["URL"].strip()
            try:
                d = registered_domain(u)
                if not d or not d.endswith((".com", ".org", ".net")):
                    continue
                if row["label"] == "0":
                    positive.add(d)
                elif (
                    row["label"] == "1"
                    and is_control_home(u, {d})
                    and urlsplit(u).hostname
                ):
                    candidates.add(d)
            except (UnicodeError, ValueError):
                continue
    roots = sorted(
        (d for d in candidates - positive if digest(d) not in known),
        key=lambda d: digest("uci-capture-controls-494:" + d),
    )[:limit]
    if not roots:
        raise ValueError("empty control frame")
    entry["official_gov_domains"] = roots
    chunk = gzip.compress(json.dumps(entry, sort_keys=True).encode(), mtime=0)
    config.update(
        protocol="journal-independent-homepage-controls-v1",
        sha256=hashlib.sha256(chunk).hexdigest(),
        fingerprints_gzip_b64=base64.b64encode(chunk).decode(),
        source_sha256=UCI_SHA,
        candidate_count=len(roots),
    )
    output.write_text(json.dumps(config))
    print(f"Selected {len(roots)} independent-source control roots")


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    for arg in ("source", "index", "output"):
        args.add_argument("--" + arg, required=True, type=Path)
    build(**vars(args.parse_args()))
