from subjects import *
from form_context import features
from concurrent.futures import ProcessPoolExecutor
from lxml import etree
import pyarrow.parquet as pq
from hard_controls import block
from cohort import Seen, raw, unique
from scipy.optimize import linear_sum_assignment
from scipy.spatial.distance import cdist


def main():
    root = R / "release"
    base = read(P / "cohort.jsonl")
    seen = Seen()
    seen.load_prior()
    for r in base + read(P / "native.jsonl"):
        seen.add(r)
    for m in ("fit", "confirm", "fresh", "fresh2", "fresh3", "fresh4"):
        for r in raw(m):
            seen.add(r)
    for name in ("design", "confirmation_design", "ranked_stress_design"):
        for r in read(B / "data" / (name + ".jsonl")):
            seen.domains.add(r["domain"])
    hard = read(root / "data/hard_control_design.jsonl")
    pmap = {r["id"]: r for r in read(P / "public_dom.jsonl")}
    for r in hard:
        seen.add(pmap[r["id"]])
    bank = rank_keys()
    rest = unique([r for r in pmap.values() if not ranked(r["domain"], bank)], seen)
    from collections import defaultdict
    import numpy as np

    blocks = defaultdict(lambda: [[], []])
    fresh = []
    for r in sorted(rest, key=lambda r: key("replication494/" + r["id"])):
        v = block(r)
        blocks[(v[0], int(v[1] > 0), v[2])][r["y"]].append(r)
    for st, (a, b) in sorted(blocks.items()):
        if not a or not b:
            continue
        ia, ib = linear_sum_assignment(
            cdist([r["dom"][11:13] for r in a], [r["dom"][11:13] for r in b])
        )
        for i, j in zip(ia, ib):
            pair = len(fresh) // 2 + 1
            fresh.extend(
                dict(r, panel="replication", group=key(r["domain"]), pair=pair)
                for r in (a[i], b[j])
            )
    study = (
        base
        + [dict(pmap[r["id"]], panel="hard73", pair=r["pair"]) for r in hard]
        + fresh
    )
    wanted = {r["id"] for r in study}
    cache = {}
    for m in ("fit", "confirm", "fresh", "fresh2", "fresh3", "fresh4"):
        for r in read(P / m / "phishpedia.jsonl"):
            i = r["image"][:22]
            if i in wanted and i not in cache:
                cache[i] = features(
                    gzip.decompress(
                        (P / m / (r["image"] + ".html.gz")).read_bytes()
                    ).decode("utf-8-sig", "replace"),
                    r["url"],
                )
    for n in ("ben", "ph"):
        pf = pq.ParquetFile(P / (n + ".parquet"))
        for b in pf.iter_batches(
            columns=["URL", "full_html", "folder_name"], batch_size=32
        ):
            for row in b.to_pylist():
                i = key("Phish360/" + row["folder_name"])[:22]
                if i in wanted:
                    cache[i] = features(row["full_html"], row["URL"].strip())
    assert cache.keys() >= wanted
    out = [
        dict(
            id=r["id"],
            source=r["source"],
            panel=r["panel"],
            group=key(r["domain"]),
            pair=r.get("pair"),
            y=r["y"],
            ranked=ranked(r["domain"], bank),
            dom=r["dom"],
            context=cache[r["id"]],
        )
        for r in study
    ]
    (root / "data/form_design.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in out)
    )
    print("extra replication pairs", len(fresh) // 2, flush=True)


if __name__ == "__main__":
    main()
