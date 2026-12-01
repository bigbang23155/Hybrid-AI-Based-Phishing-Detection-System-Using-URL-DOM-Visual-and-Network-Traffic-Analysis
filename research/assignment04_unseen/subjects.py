import sys, json, base64, gzip, hashlib, os
from pathlib import Path
import numpy as np
from evidence import key

REPO = Path(__file__).resolve().parents[2]
R = Path(os.getenv("A04_STUDY_DIR", Path.cwd())).resolve()
P = R / "private"
B = R / "previous/baseline"


def read(p):
    return [json.loads(l) for l in p.open() if l.strip()] if p.exists() else []


def rank_keys():
    return {x.tobytes() for x in np.load(B / "bundle/historical_rank_keys.npy")}


def ranked(d, bank):
    return bytes.fromhex(key(d))[:12] in bank


def official():
    out = set()
    for f in (REPO / "research/multimodal_dev").glob("*request.json"):
        j = json.loads(f.read_text())
        if "fingerprints_gzip_b64" in j:
            v = json.loads(
                gzip.decompress(base64.b64decode(j["fingerprints_gzip_b64"]))
            )
            if isinstance(v, dict):
                out.update(v.get("domains", []))
    return out


def public(rows, bank, protect):
    used = set()
    ret = []
    for y in (0, 1):
        examples = sorted(
            (
                r
                for r in rows
                if r["y"] == y
                and not ranked(r["domain"], bank)
                and key(r["domain"]) not in protect
            ),
            key=lambda r: key("494-unseen-A/" + r["domain"]),
        )
        added = 0
        for r in examples:
            if r["template"] in used:
                continue
            used.add(r["template"])
            ret.append(r)
            added += 1
            if added == 240:
                break
    return ret


def main():
    bank = rank_keys()
    domains = set()
    for m in ("fit", "confirm", "fresh"):
        for f in (P / m).glob("window*jsonl"):
            for r in read(f):
                if not ranked(r["domain"], bank):
                    domains.add(r["domain"])
    reserved = official() | {
        r["domain"]
        for n in ("design", "confirmation_design", "ranked_stress_design")
        for r in read(B / "data" / (n + ".jsonl"))
    }
    domain_rows = public(read(P / "public_dom.jsonl"), bank, reserved)
    domains.update(r["domain"] for r in domain_rows)
    (P / "requested_domains.txt").write_text("\n".join(sorted(domains)))
    print(len(domains), len(domain_rows), flush=True)


if __name__ == "__main__":
    main()
