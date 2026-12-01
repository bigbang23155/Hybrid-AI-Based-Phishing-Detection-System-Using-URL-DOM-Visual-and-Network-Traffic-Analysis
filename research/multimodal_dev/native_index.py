"""Build a digest-exclusion index and a mixed university/government candidate list."""

import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

from phishing_url.url_cleaning import registered_domain
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import WINDOW, make_index


# Preserve the byte prefix of the archived candidate ordering.
ORDER_PREFIX = bytes.fromhex("6a6f75726e616c").decode("ascii")


def build(old, previous, universities, registry, out):
    make_index(
        old,
        previous / "supplement.jsonl",
        out,
        [previous / k for k in ("authenticated_captures", "wave2_data", "benign_data")],
        registry,
    )
    packet = json.loads(out.read_text())
    entry = json.loads(
        gzip.decompress(base64.b64decode(packet["fingerprints_gzip_b64"]))
    )
    domains = {
        s
        for r in json.loads(universities.read_text())
        for d in r["domains"]
        if (s := registered_domain("https://" + d.strip().lower())) == d.strip().lower()
        and s.endswith(
            (
                ".edu",
                ".ac.uk",
                ".edu.au",
                ".edu.tw",
                ".ac.jp",
                ".ac.nz",
                ".edu.my",
                ".edu.sg",
            )
        )
    }
    known = set(entry["domains"])
    gov = sorted(entry["official_gov_domains"], key=lambda x: digest(ORDER_PREFIX + x))[
        :750
    ]
    edu = sorted(
        (d for d in domains if digest(d) not in known),
        key=lambda d: digest(ORDER_PREFIX + d),
    )[:2200]
    entry.update(
        official_gov_domains=sorted(set(gov + edu)),
        university_source="Hipo/university-domains-list@9b4b101d01263bdb3f03534a530ffdb4eecb5642",
        university_registry_sha256=hashlib.sha256(
            universities.read_bytes()
        ).hexdigest(),
    )
    payload = gzip.compress(json.dumps(entry).encode(), mtime=0)
    packet.update(
        protocol="a04-stratified-dev-v1",
        window=WINDOW,
        sha256=hashlib.sha256(payload).hexdigest(),
        fingerprints_gzip_b64=base64.b64encode(payload).decode(),
    )
    out.write_text(json.dumps(packet) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("old", "previous", "universities", "registry", "out"):
        p.add_argument("--" + k, type=Path, required=True)
    build(**vars(p.parse_args()))
