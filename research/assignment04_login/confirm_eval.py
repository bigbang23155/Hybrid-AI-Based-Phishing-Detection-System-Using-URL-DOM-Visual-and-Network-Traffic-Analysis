from pathlib import Path
import hashlib, json
from collections import Counter, defaultdict
import joblib
from model import centered
from refine import corrected, predict
from evaluate import write, outcomes, pair

P = Path(__file__).resolve().parent
q = P / "private"
c = q / "confirm"
m = P.parent / "match_round"
out = P / "release"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def lines(p):
    return list(map(json.loads, p.open()))


def main():
    from research.multimodal_dev.public_capture import entry
    from vision import make_directory
    from binding import features, compact_directory, rank_map

    f = json.loads((out / "confirmation_freeze.json").read_text())
    assert (
        hashlib.sha256((out / "highres_heads.joblib").read_bytes()).hexdigest()
        == f["weights_sha256"]
    )
    domain = set()
    templ = set()
    imgs = set()
    near = set()
    counts = Counter()
    for name in ("zen", "hf", "native", "lnu", "phishpedia"):
        for r in lines(q / (name + ".jsonl")):
            domain.add(sha(r["domain"]))
            templ.add(r["template"])
            imgs.add(r["image"])
            data = json.loads((q / "features" / (r["image"] + ".json")).read_text())
            if "dhash" in data:
                near.add(data["dhash"])
    for name in (
        "external_design",
        "zen_confirmed",
        "hf_confirmed",
        "hf_roles_confirmed",
    ):
        for r in lines(m / "release" / (name + ".jsonl")):
            domain.add(r["domain_sha256"])
            templ.add(r.get("template_sha256"))
            imgs.add(r.get("image"))
            if r.get("dhash") is not None:
                near.add(r["dhash"])
    for name in ("native", "topup"):
        original = entry(
            json.loads(
                (m / "code/research/multimodal_dev" / (name + "_request.json")).read_text()
            )
        )
        domain.update(original["domains"])
        templ.update(original["templates"])
        near.update(map(int, original["images"]))
    for name in ("anchors", "rows"):
        for r in json.loads((m / "private" / (name + ".json")).read_text()):
            domain.update([r.get("domain_sha256"), r.get("submitted_sha256")])
            templ.add(r.get("template_sha256"))
            imgs.add(r.get("image_sha256"))
            if r.get("dhash") is not None:
                near.add(r["dhash"])
    templ.discard(None)
    data = lines(c / "phishpedia.jsonl")
    parent = list(range(len(data)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen = {}
    pairs = []
    bad = set()
    for i, r in enumerate(data):
        t = json.loads((c / "features" / (r["image"] + ".json")).read_text())
        d = sha(r["domain"])
        for k in (("domain", d), ("template", r["template"]), ("image", r["image"])):
            if k in seen:
                parent[root(i)] = root(seen[k])
            else:
                seen[k] = i
        if "error" in t:
            bad.add(i)
            continue
        for j, h in pairs:
            if (h ^ t["dhash"]).bit_count() <= 4:
                parent[root(i)] = root(j)
        pairs.append((i, t["dhash"]))
        if (
            d in domain
            or r["template"] in templ
            or r["image"] in imgs
            or any((v ^ t["dhash"]).bit_count() <= 4 for v in near)
        ):
            bad.add(i)
    groups = defaultdict(list)
    for i in range(len(data)):
        groups[root(i)].append(i)
    directory = make_directory(json.loads((q / "brands.json").read_text()))
    known = compact_directory(directory)
    ranks = rank_map(q / "tranco7pxx.zip")
    model = joblib.load(out / "highres_heads.joblib")["origin_detail"]
    old = joblib.load(out / "bundle/frozen_heads.joblib")["external_visual"]
    design = []
    for items in groups.values():
        if any(i in bad for i in items) or len({data[i]["label"] for i in items}) != 1:
            counts["linked_or_ambiguous"] += len(items)
            continue
        i = min(items, key=lambda i: data[i]["image"])
        r = data[i]
        d = sha(r["domain"])
        t = json.loads((c / "features" / (r["image"] + ".json")).read_text())
        words = t["detail"] + t["words"]
        rank = ranks.get(bytes.fromhex(d)[:12], 0)
        vf, st, g = features(
            r["host"], r["domain"], words, t, directory, known, rank, True, False
        )
        design.append(
            dict(
                id=r["image"][:22],
                domain=d,
                source="Phishpedia",
                window=r["window"],
                y=r["label"],
                frozen=float(old.predict_proba([t["visual"]])[0, 1]),
                binding=dict(
                    bind=vf, stratum=st, gate=g, ranked=bool(rank), visible=bool(vf[13])
                ),
                pixels=t["visual"],
            )
        )
        counts["other_group_members"] += len(items) - 1
    with (out / "confirmation_design.jsonl").open("w") as s:
        for r in design:
            print(json.dumps(r, separators=(",", ":")), file=s)
    evaluate_confirmation(out, out)
    counts["archive_rows"] = len(data)
    counts["eligible"] = len(design)
    (out / "confirmation_screening.json").write_text(json.dumps(counts, indent=2))


def evaluate_confirmation(src, dest):
    design = lines(src / "confirmation_design.jsonl")
    model = joblib.load(src / "highres_heads.joblib")["origin_detail"]
    v = predict(model["model"], design, model["family"])
    rs = []
    for r, u in zip(design, v):
        rs.append(
            dict(
                id=r["id"],
                domain=r["domain"],
                y=r["y"],
                visible=r["binding"]["visible"],
                ranked=r["binding"]["ranked"],
                frozen=centered(r["frozen"], 0.4),
                origin_detail=corrected(r, u, model["cuts"], model["family"]),
            )
        )
    ps = pair(design)
    ids = {p[k] for p in ps for k in ("normal", "phish")}
    metrics = []
    for name, sel in [
        ("all", rs),
        ("visible", [r for r in rs if r["visible"]]),
        ("matched", [r for r in rs if r["id"] in ids]),
        ("ranked", [r for r in rs if r["ranked"]]),
        ("unranked", [r for r in rs if not r["ranked"]]),
    ]:
        for a in ("frozen", "origin_detail"):
            metrics.append(dict(panel=name, policy=a, **outcomes(sel, a)))
    write(dest / "confirmation_metrics.csv", metrics)
    write(dest / "confirmation_predictions.csv", rs)
    if ps:
        write(dest / "confirmation_pairs.csv", ps)


if __name__ == "__main__":
    main()
