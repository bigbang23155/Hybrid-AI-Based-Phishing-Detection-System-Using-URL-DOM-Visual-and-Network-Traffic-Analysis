"""Build a separate complexity-stratified URL/DOM cohort from pinned train shards."""

import argparse
import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import FEATURES, dom_features, url_features, vector
from research.full_model_v2.prepare import SCHEMA
from research.urlscan_v1.similarity import Structure

SHARDS = {
    "train-002.parquet": "75d891908c1f921542ea9e4f94578f8442da05333621f1cb3ef386c9698935a7",
    "train-055.parquet": "205a7e1cf4fb11032683e90fdbd1c13ddc9d9dd86109658d13e69929b53b31d0",
}
REVISION = "eabec4b7a66324b79cc8a0ad856d1731dc26fe1a"


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def structure(s):
    p = Structure()
    p.feed(s)
    p.close()
    if not p.tokens:
        raise ValueError("no markup")
    return digest("\n".join(p.tokens)), sum(not t.startswith("</") for t in p.tokens)


def stratum(tags):
    return "simple" if tags < 199.5 else "complex" if tags >= 1055 else "middle"


def exclusions(old, root):
    domains, contents, templates = set(), set(), set()
    for name in ("new_public_captures", "original_public_captures"):
        directory = old / name
        for rec in json.loads((directory / "records.json").read_text()):
            domains.update(
                digest(registered_domain(rec[k])) for k in ("url", "final_url")
            )
            if "dom" in rec["artifacts"]:
                item = rec["artifacts"]["dom"]
                contents.add(item["sha256"])
                try:
                    templates.add(
                        structure(
                            (directory / rec["id"] / item["file"])
                            .read_bytes()
                            .decode("utf-8-sig")
                        )[0]
                    )
                except (ValueError, UnicodeError):
                    pass
    for line in (old / "cohort/development.jsonl").read_text().splitlines():
        row = json.loads(line)
        domains.add(digest(row["domain"]))
        contents.add(row["html_sha256"])
    for p in (old / "manual_snapshots").glob("*.html.txt"):
        try:
            templates.add(structure(p.read_text())[0])
        except (ValueError, UnicodeError):
            pass
    historical_exclusions(root, domains, contents)
    return domains, contents, templates


def historical_exclusions(root, domains, contents):
    paths = list(
        (root / "research/robustness_v1/evidence").glob(
            "history*/historical_exposure_registry.jsonl*"
        )
    )
    paths.append(root / "results/assignment03/holdout_v1/partition_manifest.jsonl.gz")
    for path in paths:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt") as f:
            for line in f:
                row = json.loads(line)
                domains.add(row.get("registered_domain_sha256"))
                contents.add(row.get("html_sha256"))


def build(old, directory, root, dest):
    import pyarrow.parquet as pq

    limits = {"train": 40, "validation": 20}
    domains, contents, templates = exclusions(old, root)
    counts = Counter()
    reasons = Counter()
    rows = []
    domain_labels = {}
    for name, expected in SHARDS.items():
        path = directory / name
        with path.open("rb") as source:
            assert hashlib.file_digest(source, "sha256").hexdigest() == expected
        for item in pq.read_table(path, columns=["url", "label"]).to_pylist():
            domain = registered_domain(item["url"])
            domain_labels.setdefault(domain, set()).add(item["label"])
    for name, expected in SHARDS.items():
        offset = 0
        for batch in pq.ParquetFile(directory / name).iter_batches(
            batch_size=16, columns=["url", "label", "html"]
        ):
            for item in batch.to_pylist():
                idx = offset
                offset += 1
                url = item["url"]
                label = {"benign": 0, "phish": 1}.get(item["label"])
                domain = registered_domain(url)
                dh = digest(domain)
                if (
                    not domain
                    or dh in domains
                    or len(domain_labels[domain]) != 1
                    or label is None
                ):
                    reasons["domain_or_label_excluded"] += 1
                    continue
                split = (
                    "validation"
                    if int(digest("submission-v3:" + domain)[:8], 16) % 3 == 0
                    else "train"
                )
                html = item["html"]
                if (
                    not html
                    or len(html.encode()) > 2 * 1024 * 1024
                    or digest(html) in contents
                ):
                    reasons["content_excluded"] += 1
                    continue
                try:
                    th, tags = structure(html)
                    bucket = stratum(tags)
                    key = (split, label, bucket)
                    if counts[key] >= limits[split] or th in templates:
                        reasons["quota_or_duplicate_template"] += 1
                        continue
                    dom = dom_features(html, url)
                    assert stratum(dom["tag_count"]) == bucket
                    u = url_features(url)
                except (ValueError, UnicodeError, TypeError):
                    reasons["extraction_failed"] += 1
                    continue
                f = {m: [None] * len(v) for m, v in FEATURES.items()}
                f.update(url=vector("url", u), dom=vector("dom", dom))
                rows.append(
                    {
                        "schema": SCHEMA,
                        "id": digest(f"{expected}:{idx}"),
                        "group": dh,
                        "partition": split,
                        "label": label,
                        "label_source": "phreshphish_publication",
                        "features": f,
                        "stratum": bucket,
                        "domain_sha256": dh,
                        "html_sha256": digest(html),
                        "template_sha256": th,
                        "shard": name,
                        "source_row": idx,
                    }
                )
                counts[key] += 1
                domains.add(dh)
                contents.add(digest(html))
                templates.add(th)
    dest.mkdir(exist_ok=True, parents=True)
    (dest / "supplement.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    receipt = {
        "counts": {str(k): v for k, v in counts.items()},
        "screening": dict(reasons),
        "revision": REVISION,
        "shards": SHARDS,
        "limits": limits,
        "tag_cuts": [199.5, 1055],
        "source_rows": sum(counts.values()) + sum(reasons.values()),
        "source_labels": "published",
        "test_access": "capture identifiers and deduplication fingerprints only; no holdout scoring",
    }
    (dest / "supplement_receipt.json").write_text(json.dumps(receipt, indent=2))
    print(receipt, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ["old", "directory", "root", "dest"]:
        p.add_argument("--" + name, type=Path, required=True)
    build(**vars(p.parse_args()))
