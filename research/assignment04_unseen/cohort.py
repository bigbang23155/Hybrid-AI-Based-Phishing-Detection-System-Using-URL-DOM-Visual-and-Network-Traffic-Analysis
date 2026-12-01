"""Build panels without consulting prediction scores."""

import json, gzip, base64
from collections import Counter, defaultdict
from subjects import B, P, REPO, read, key, rank_keys, ranked, official, public


class Seen:
    def __init__(self):
        self.domains = set()
        self.templates = set()
        self.images = set()
        self.near = set()

    def add(self, r):
        self.domains.add(key(r["domain"]))
        self.templates.update(
            t for t in [r.get("template"), r.get("old_template")] if t
        )
        self.images.add(r["id"])
        if "dhash" in r:
            self.near.add(int(r["dhash"], 16))

    def match(self, r):
        if (
            key(r["domain"]) in self.domains
            or r["template"] in self.templates
            or r.get("old_template") in self.templates
            or r["id"] in self.images
        ):
            return True
        return "dhash" in r and any(
            (int(r["dhash"], 16) ^ i).bit_count() <= 4 for i in self.near
        )

    def load_prior(self):
        self.domains.update(official())
        for f in (REPO / "research/multimodal_dev").glob(
            "*request.json"
        ):
            conf = json.loads(f.read_text())
            if "fingerprints_gzip_b64" not in conf:
                continue
            v = json.loads(
                gzip.decompress(base64.b64decode(conf["fingerprints_gzip_b64"]))
            )
            self.templates.update(v.get("templates", []))
            self.near.update(int(x) for x in v.get("images", []) if x is not None)


def raw(m):
    a = []
    for r in read(P / m / "phishpedia.jsonl"):
        f = P / "vectors" / (r["image"] + ".json")
        if f.exists():
            a.append(json.loads(f.read_text()))
    return a


def unique(rows, seen):
    # Drop mixed-label groups, select one representative per connected component.
    keys = {}
    pairs = []
    parent = list(range(len(rows)))

    def root(i):
        while i != parent[i]:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    bad = set()
    for i, r in enumerate(rows):
        for k in [("d", r["domain"]), ("t", r["template"]), ("i", r["id"])] + (
            [("o", r["old_template"])] if r.get("old_template") else []
        ):
            if k in keys:
                parent[root(i)] = root(keys[k])
            keys[k] = i
        if "dhash" in r:
            n = int(r["dhash"], 16)
            for j, m in pairs:
                if (n ^ m).bit_count() <= 4:
                    parent[root(i)] = root(j)
            pairs.append((i, n))
        if seen.match(r):
            bad.add(i)
    groups = defaultdict(list)
    for i in range(len(rows)):
        groups[root(i)].append(i)
    out = []
    for ix in groups.values():
        if any(i in bad for i in ix) or len({rows[i]["y"] for i in ix}) > 1:
            continue
        i = min(ix, key=lambda i: key("representativeR2/" + rows[i]["id"]))
        out.append(rows[i])
    return out


def main():
    banks = rank_keys()
    seen = Seen()
    seen.load_prior()
    past = (
        read(B / "data/design.jsonl")
        + read(B / "data/confirmation_design.jsonl")
        + read(B / "data/ranked_stress_design.jsonl")
    )
    for r in past:
        seen.domains.add(r["domain"])
        seen.images.add(r["id"])
    fit_raw = raw("fit")
    old = raw("confirm")
    old_ids = {
        r["id"]
        for r in read(B / "data/confirmation_design.jsonl")
        if not r["binding"]["ranked"]
    }
    prior = [r for r in old if r["id"] in old_ids]
    assert {r["id"] for r in prior} == old_ids, "incomplete original diagnostic"
    prior = list({r["id"]: r for r in prior}.values())
    for r in fit_raw + old:
        seen.add(r)
    fresh_raw = sum((raw(i) for i in ["fresh", "fresh2", "fresh3", "fresh4"]), [])
    fresh = unique(fresh_raw, seen)
    fit_seen = Seen()
    fit_seen.load_prior()
    fit_seen.domains.update(r["domain"] for r in past if r.get("split") != "fit")
    for r in old + fresh_raw:
        fit_seen.add(r)
    fit = unique(fit_raw, fit_seen)
    for r in fresh_raw:
        seen.add(r)
    dom_rows = public(read(P / "public_dom.jsonl"), banks, seen.domains)
    doms = unique(dom_rows, seen)
    for r in doms:
        r["panel"] = (
            "public_holdout"
            if int(key("dom-split-r2/" + r["domain"])[:8], 16) % 5 == 0
            else "public_fit"
        )
    allrows = [
        dict(r, panel=m)
        for m, rr in [("paired_fit", fit), ("old63", prior), ("new", fresh)]
        for r in rr
    ] + doms
    for r in allrows:
        r["ranked"] = ranked(r["domain"], banks)
    (P / "cohort.jsonl").write_text("".join(json.dumps(r) + "\n" for r in allrows))
    (P / "final_domains.txt").write_text(
        "\n".join(sorted({r["domain"] for r in allrows if not r["ranked"]}))
    )
    print(Counter((r["panel"], r["y"], r["ranked"]) for r in allrows))


if __name__ == "__main__":
    main()
