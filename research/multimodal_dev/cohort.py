"""Create passive static cohorts, excluding seen domains, content and similar templates."""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import pyarrow.parquet as pq
from lxml.etree import ParserError

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import FEATURES
from research.full_model_v2.prepare import SCHEMA
from research.submission_v3.challenge import digest, stratum, structure
from research.submission_v3.paired_archive import read_index
from research.submission_v3.pipeline import read_rows, write_json

from .features import page, static_vectors
from .fetch import NAMES


class Duplicates:
    def __init__(self):
        self.visible = set()
        self.bands = defaultdict(list)
        self.sketches = []

    def near(self, s, n):
        if len(s) < 18:
            return False
        candidates = {i for key in s[:5] for i in self.bands[key]}
        for i in candidates:
            ref, nt = self.sketches[i]
            if min(n, nt) < 0.8 * max(n, nt):
                continue
            union = sorted(set(s) | ref)[:64]
            if sum(h in ref and h in s for h in union) >= 0.88 * len(union):
                return True
        return False

    def add(self, v, s, n):
        if v:
            self.visible.add(v)
        if len(s) >= 18:
            i = len(self.sketches)
            self.sketches.append((set(s), n))
            for key in s[:5]:
                self.bands[key].append(i)


def extra_base(old, previous, seen):
    # Read historical DOM fingerprints only, including captures associated with the locked set.
    for directory in [old / "original_public_captures", old / "new_public_captures"]:
        for r in json.loads((directory / "records.json").read_text()):
            dom = r["artifacts"].get("dom")
            if not dom:
                continue
            try:
                _, v, s, n = page(
                    (directory / r["id"] / dom["file"])
                    .read_bytes()
                    .decode("utf-8-sig"),
                    r["final_url"],
                )
                seen.add(v, s, n)
            except (ValueError, TypeError, ParserError, UnicodeError):
                continue
    for name in ["authenticated_captures", "wave2_data", "benign_data"]:
        directory = previous / name
        for r in read_rows(directory / "records.jsonl"):
            sub = directory / r["id"]
            u = json.loads((sub / "result.json").read_text())["page"]["url"]
            _, v, s, n = page((sub / "dom.html").read_text(encoding="utf-8-sig"), u)
            seen.add(v, s, n)


def ingest(shards, old, previous, output, previous_shards=None):
    output.mkdir(parents=True, exist_ok=False)
    doms, contents, templates, _, _ = read_index(
        Path("research/multimodal_dev/native_request.json")
    )
    # native_request also contains blocked identities from the last v3.1 confirmation.
    seen = Duplicates()
    if (old is None) != (previous is None):
        raise ValueError("both private-history inputs must be supplied together")
    if old is not None:
        extra_base(old, previous, seen)
        prior = {
            (r["shard"], r["source_row"]): r
            for r in read_rows(previous / "supplement.jsonl")
        }
        previous_shards = previous_shards or shards.parent.parent / "release_inputs/shards"
        for fname in sorted({k[0] for k in prior}):
            offset = 0
            for batch in pq.ParquetFile(previous_shards / fname).iter_batches(
                batch_size=64, columns=["url", "html"]
            ):
                for i, row in enumerate(batch.to_pylist(), offset):
                    if (fname, i) in prior:
                        _, v, s, n = page(row["html"], row["url"])
                        seen.add(v, s, n)
                offset += batch.num_rows
    labels = defaultdict(set)
    files = {}
    for r in json.loads((shards / "inventory.json").read_text()):
        p = shards / r["name"]
        with p.open("rb") as fp:
            if hashlib.file_digest(fp, "sha256").hexdigest() != r["sha256"]:
                raise ValueError("shard hash mismatch")
        files[p.name] = r
        for row in pq.read_table(p, columns=["url", "label"]).to_pylist():
            try:
                labels[registered_domain(row["url"])].add(row["label"])
            except ValueError:
                continue
    counts = Counter()
    reasons = Counter()
    rows = []
    n_seen = 0
    for name in NAMES:
        split = "validation" if name == NAMES[-1] else "train"
        cap = 90 if split == "validation" else 260
        offset = 0
        for batch in pq.ParquetFile(shards / name).iter_batches(
            batch_size=32, columns=["label", "url", "html", "date"]
        ):
            for i, a in enumerate(batch.to_pylist(), offset):
                n_seen += 1
                if all(
                    counts[split, y, s] >= cap
                    for y in (0, 1)
                    for s in ("simple", "middle", "complex")
                ):
                    reasons["all_cells_full"] += 1
                    continue
                url = a["url"]
                date = str(a["date"])
                label = {"benign": 0, "phish": 1}.get(a["label"])
                if label is None or (
                    date >= "2025-01-01" if split == "train" else date < "2025-07-01"
                ):
                    reasons["date_or_label"] += 1
                    continue
                try:
                    domain = registered_domain(url)
                    dh = digest(domain)
                    if not domain or dh in doms or len(labels[domain]) != 1:
                        reasons["seen_or_mixed_domain"] += 1
                        continue
                    markup = a["html"]
                    if not markup or len(markup.encode()) > 2 * 1024 * 1024:
                        reasons["size"] += 1
                        continue
                    ch = digest(markup)
                    if ch in contents:
                        reasons["same_html"] += 1
                        continue
                    th, tags = structure(markup)
                    level = stratum(tags)
                    if counts[split, label, level] >= cap or th in templates:
                        reasons["quota_or_exact_structure"] += 1
                        continue
                    u, d, z, v, s, n = static_vectors(markup, url)
                    if stratum(d[0]) != level:
                        reasons["parser_disagreement"] += 1
                        continue
                    if v and v in seen.visible or seen.near(s, n):
                        reasons["visible_text_or_near_structure"] += 1
                        continue
                except (
                    ValueError,
                    TypeError,
                    UnicodeError,
                    ParserError,
                    OverflowError,
                ):
                    reasons["parse_error"] += 1
                    continue
                f = {m: [None] * len(names) for m, names in FEATURES.items()}
                f.update(url=u, dom=d)
                rows.append(
                    {
                        "schema": SCHEMA,
                        "id": digest(files[name]["sha256"] + ":" + str(i)),
                        "partition": split,
                        "group": dh,
                        "label": label,
                        "label_source": "phreshphish_publication",
                        "features": f,
                        "sem": z,
                        "stratum": level,
                        "visible_hash": v,
                        "sketch": s,
                        "struct_size": n,
                        "domain_sha256": dh,
                        "html_sha256": ch,
                        "template_sha256": th,
                        "source_row": i,
                        "shard": name,
                        "publisher_date": date,
                    }
                )
                counts[split, label, level] += 1
                doms.add(dh)
                contents.add(ch)
                templates.add(th)
                seen.add(v, s, n)
            offset += batch.num_rows
        print(name, len(rows), flush=True)
    if len(rows) < 100:
        raise ValueError("insufficient static cohort")
    (output / "rows.jsonl").write_text(
        "".join(json.dumps(r, allow_nan=False) + "\n" for r in rows)
    )
    write_json(
        output / "intake.json",
        {
            "counts": {str(k): v for k, v in counts.items()},
            "reasons": dict(reasons),
            "source_rows": n_seen,
            "registered_domains": len({r["group"] for r in rows}),
            "shards": files,
            "test_evaluations": 0,
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("shards", "old", "previous", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument("--previous-shards", type=Path)
    ingest(**vars(p.parse_args()))
