import json, gzip, sys
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from lxml import etree
from evidence import surface, glimpse
from subjects import P, B, read
from research.full_model_v2.features import visual_features, FEATURES
from research.full_model_v2.prepare import image_hash


def one(item):
    mode, r = item
    id = r["image"]
    dest = P / "vectors" / (id + ".json")
    if dest.exists():
        return
    try:
        img = (P / mode / "png" / (id + ".png")).read_bytes()
        raw = gzip.decompress((P / mode / (id + ".html.gz")).read_bytes())
        data = surface(raw.decode("utf-8-sig", errors="replace"), r["url"])
        g, _ = glimpse(img)
        v = visual_features(img)
        data.update(
            id=id[:22],
            domain=r["domain"],
            visual=g,
            global_pixels=[v[k] for k in FEATURES["visual"]],
            dhash=f"{image_hash(img):016x}",
            old_template=r["template"],
            source="Phishpedia",
            url=r["url"],
            y=r["label"],
        )
        dest.write_text(json.dumps(data))
    except (ValueError, OSError, UnicodeError, etree.LxmlError) as err:
        print("rejected", id[:22], type(err).__name__, flush=True)


def main():
    (P / "vectors").mkdir(exist_ok=True)
    for m in sys.argv[1:]:
        rows = read(P / m / "phishpedia.jsonl")
        if not rows:
            continue
        with ProcessPoolExecutor(3) as e:
            list(e.map(one, [(m, r) for r in rows], chunksize=4))
        print(m, len(rows), flush=True)


if __name__ == "__main__":
    main()
