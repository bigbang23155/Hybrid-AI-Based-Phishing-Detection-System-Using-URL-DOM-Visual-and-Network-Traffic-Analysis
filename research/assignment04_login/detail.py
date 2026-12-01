"""Read small visible text in the original viewport while preserving screenshot coordinates."""

import csv, io, os, re, subprocess
from PIL import Image, ImageOps


def _read(im, box, w, h):
    tile = im.crop(box)
    ratio = min(2.5, 2100 / tile.width, 1800 / tile.height)
    tile = tile.resize(
        (round(tile.width * ratio), round(tile.height * ratio)),
        Image.Resampling.LANCZOS,
    )
    lum = ImageOps.grayscale(tile)
    if lum.resize((1, 1)).getpixel((0, 0)) < 105:
        lum = ImageOps.invert(lum)
    lum = ImageOps.autocontrast(lum, cutoff=0.4)
    out = io.BytesIO()
    lum.save(out, format="PNG")
    v = subprocess.run(
        ["tesseract", "stdin", "stdout", "--psm", "11", "-l", "eng", "tsv"],
        input=out.getvalue(),
        capture_output=True,
        timeout=24,
        check=True,
        env=dict(os.environ, OMP_THREAD_LIMIT="1"),
    )
    return [
        [
            r["text"].strip(),
            (box[1] + float(r["top"]) / ratio) / h,
            float(r["height"]) / ratio / h,
        ]
        for r in csv.DictReader(
            io.StringIO(v.stdout.decode(errors="replace")), delimiter="\t"
        )
        if r.get("level") == "5" and r["text"].strip() and float(r["conf"]) >= 35
    ]


def words(blob):
    im = ImageOps.exif_transpose(Image.open(io.BytesIO(blob))).convert("RGB")
    w, h = im.size
    h = min(h, round(w * 1.15))
    im = im.crop((0, 0, w, h))
    a = _read(im, (0, 0, w, h), w, h)
    inner = (int(w * 0.16), int(h * 0.08), int(w * 0.84), int(h * 0.90))
    if len(a) < 32 or not re.search(
        r"password|username|e.?mail|sign\s?in|log\s?in", " ".join(x[0] for x in a), re.I
    ):
        a += _read(im, inner, w, h)
    return a


if __name__ == "__main__":
    import json
    from pathlib import Path
    from concurrent.futures import ThreadPoolExecutor

    p = Path(__file__).resolve().parent / "private"
    cache = p / "text_detail"
    cache.mkdir(exist_ok=True)
    data = list(map(json.loads, (p.parent / "release/design.jsonl").open()))
    ids = {r["id"] for r in data}
    ids.update(r["image"][:22] for r in map(json.loads, (p / "native.jsonl").open()))

    def run(f):
        dest = cache / (f.stem + ".json")
        if dest.exists():
            return
        try:
            a = words(f.read_bytes())
        except (OSError, ValueError, subprocess.SubprocessError):
            a = []
        dest.write_text(json.dumps(a))

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(run, [f for f in (p / "png").glob("*.png") if f.stem[:22] in ids]))
