"""Prepare an anonymized frozen matrix from offline captures and earlier archive records."""

import csv, json
from pathlib import Path
from collections import Counter
from subjects import B, P, R, key, read
from history import CRAWLS
from learner import history_vector


def main():
    out = R / "release"
    (out / "data").mkdir(exist_ok=True, parents=True)
    rows = read(P / "cohort.jsonl") + read(P / "native.jsonl")
    prev = {
        r["id"]: r
        for r in csv.DictReader(
            (B / "results/confirmation_predictions.csv").open(encoding="utf-8-sig")
        )
    }
    evidence = []
    for r in rows:
        snaps = []
        for crawl in CRAWLS:
            p = P / "history" / (key(r["domain"]) + "." + crawl + ".json")
            s = json.loads(p.read_text()) if p.exists() else None
            snaps.append(s)
            if r["ranked"] or (r["panel"] == "http_replay" and not r["login"]):
                continue
            rec = (s or {}).get("record") or {}
            old = (s or {}).get("old_html") or {}
            evidence.append(
                dict(
                    id=r["id"],
                    crawl=crawl,
                    status=(s or {}).get("state", "not_queried"),
                    partial=(s or {}).get("partial"),
                    timestamp=rec.get("ts"),
                    prior_content_sha256=old.get("sha256"),
                    cdx_digest=rec.get("digest"),
                    retrieved_html=bool(old),
                )
            )
        # Both captures in 2018 must predate these sources' documented 2019-or-later collection.
        # A conservative source-level cutoff substitutes for missing per-page capture times.
        hv, state, hits, oldpage = history_vector(r, snaps, "20190101000000")
        if r["ranked"] or (r["panel"] == "http_replay" and not r["login"]):
            hv, state, hits, oldpage = [0.0] * len(hv), "outside_scope", 0, False
        r.update(
            history=hv,
            history_state=state,
            historical_crawls=hits,
            prior_html=oldpage,
            group=key(r["domain"]),
        )
        if r["panel"] == "old63":
            r["old_visual_margin"] = float(prev[r["id"]]["frozen"])
            r["old_hybrid_margin"] = float(prev[r["id"]]["origin_detail"])
        if r["panel"] == "new":
            q = P / "prior_scores" / (r["id"] + ".json")
            if q.exists():
                old = json.loads(q.read_text())
                r["old_hybrid_margin"] = old["margin"]
                r["prior_route"] = old["reason"]
        for k in [
            "title_tokens",
            "domain",
            "url",
            "path",
            "dhash",
            "template",
            "old_template",
        ]:
            r.pop(k, None)
    (out / "data/design.jsonl").write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
    )
    with (out / "data/archive_receipts.csv").open("w") as f:
        w = csv.DictWriter(f, fieldnames=list(evidence[0]))
        w.writeheader()
        w.writerows(evidence)
    print("lookup", Counter(v["status"] for v in evidence))


if __name__ == "__main__":
    main()
