"""Sample disjoint byte windows in public research ZIPs; verify each member's CRC and declared length."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import build_opener, HTTPCookieProcessor, Request
from urllib.parse import urlencode, urlsplit
from lxml import html, etree
import ast, json, hashlib, random, struct, zlib
from collections import defaultdict, Counter
from context import describe, h
from phishing_url.url_cleaning import registered_domain
from research.submission_v3.challenge import structure

import gzip, os

mode = os.environ.get("A04_PANEL", "confirm")
from subjects import R
p = R / "private" / mode
p.mkdir(exist_ok=True)
(p / "png").mkdir(exist_ok=True)
archives = [
    (0, "1ymkGrDT8LpTmohOOOnA2yjhEny1XYenj", 19032021738),
    (1, "12ypEMPRQ43zGRqHGut0Esq2z5en0DH4g", 19301131139),
]
import numpy as np

ranked = {
    v.tobytes()
    for v in np.load(
        R
        / "previous/baseline/bundle/historical_rank_keys.npy"
    )
}
width = 32 * 1024**2


def endpoint(uid):
    op = build_opener(HTTPCookieProcessor())
    u = "https://drive.usercontent.google.com/download?" + urlencode(
        dict(id=uid, export="download", confirm="t")
    )
    with op.open(Request(u, headers={"Range": "bytes=0-3"}), timeout=45) as resp:
        if "text/html" not in resp.headers.get("Content-Type", ""):
            return u
        form = html.fromstring(resp.read()).xpath("//form")[0]
        return (
            form.get("action")
            + "?"
            + urlencode(
                {
                    i.get("name"): i.get("value", "")
                    for i in form.xpath(".//input[@name]")
                }
            )
        )


def members(data):
    index = 0
    store = defaultdict(dict)
    while index < len(data):
        at = data.find(b"PK\x03\x04", index)
        if at < 0 or at + 30 > len(data):
            break
        v = struct.unpack_from("<4s5H3I2H", data, at)
        size, n, x = v[7], v[-2], v[-1]
        usize = v[8]
        begin = at + 30 + n + x
        if size == 0xFFFFFFFF or usize == 0xFFFFFFFF:
            extra = data[at + 30 + n : begin]
            q = 0
            while q + 4 <= len(extra):
                tag, length = struct.unpack_from("<HH", extra, q)
                q += 4
                z = extra[q : q + length]
                q += length
                if tag != 1:
                    continue
                off = 0
                if usize == 0xFFFFFFFF and len(z) >= off + 8:
                    usize = struct.unpack_from("<Q", z, off)[0]
                    off += 8
                if size == 0xFFFFFFFF and len(z) >= off + 8:
                    size = struct.unpack_from("<Q", z, off)[0]
                break
        if v[3] not in (0, 8) or n > 350 or n < 1 or begin > len(data):
            index = at + 4
            continue
        if begin + size > len(data):
            break
        name = data[at + 30 : at + 30 + n].decode("utf-8", errors="replace")
        index = begin + size
        if "/" not in name or usize > 15 * 1024**2 or v[2] & 9:
            continue
        folder, k = name.rsplit("/", 1)
        if k not in ("info.txt", "html.txt", "shot.png"):
            continue
        comp = data[begin : begin + size]
        if not comp or (usize > 2 * 1024**2 and k == "html.txt"):
            continue
        try:
            b = zlib.decompress(comp, -15) if v[3] == 8 else comp
        except zlib.error:
            continue
        if len(b) == usize and zlib.crc32(b) & 0xFFFFFFFF == v[6]:
            store[folder][k] = b
    return store


def chunk(args):
    y, index, start, u = args
    dest = p / f"window_{y}_{index:02}.jsonl"
    if dest.is_file():
        return
    end = start + width - 1
    for attempt in range(3):
        try:
            op = build_opener()
            req = Request(
                u + "&sample494=" + str(start) + "&attempt=" + str(attempt),
                headers={"Range": f"bytes={start}-{end}"},
            )
            with op.open(req, timeout=45) as r:
                if not (
                    r.status == 206
                    and r.headers["Content-Range"].startswith(f"bytes {start}-{end}/")
                ):
                    raise ValueError("unexpected range")
                data = r.read(width + 1)
            if len(data) != width:
                raise ValueError("short range")
            break
        except (OSError, ValueError) as e:
            if attempt == 2:
                print("skip window", y, index, type(e).__name__, flush=True)
                return
    rows = []
    seen = set()
    for folder, files in sorted(
        members(data).items(), key=lambda t: h("login-window-v1" + t[0])
    ):
        if not all(k in files for k in ("html.txt", "info.txt", "shot.png")):
            continue
        try:
            markup = files["html.txt"].decode("utf-8-sig", errors="replace")
            info = files["info.txt"].decode("utf-8-sig", errors="replace").strip()
            url = ast.literal_eval(info)["url"] if y else info
            if not isinstance(url, str) or urlsplit(url).scheme not in (
                "http",
                "https",
            ):
                continue
            d = registered_domain(url)
            if (
                not d
                or d in seen
                or (
                    mode.startswith("fresh")
                    and hashlib.sha256(d.encode()).digest()[:12] in ranked
                )
            ):
                continue
            if describe(markup, url)["role"] != "login":
                continue
            img = files["shot.png"]
            if not img.startswith(b"\x89PNG"):
                continue
            sha = hashlib.sha256(img).hexdigest()
            (p / "png" / (sha + ".png")).write_bytes(img)
            (p / (sha + ".html.gz")).write_bytes(
                gzip.compress(files["html.txt"], mtime=0)
            )
            rows.append(
                dict(
                    image=sha,
                    url=url,
                    domain=d,
                    host=urlsplit(url).hostname,
                    source="Phishpedia",
                    label=y,
                    dom_login=True,
                    template=structure(markup)[0],
                    path_available=True,
                    window=index,
                )
            )
            seen.add(d)
            if len(rows) >= 12:
                break
        except (
            ValueError,
            UnicodeError,
            SyntaxError,
            KeyError,
            TypeError,
            etree.LxmlError,
        ):
            continue
    dest.write_text("".join(json.dumps(r) + "\n" for r in rows))


def main():
    tasks = []
    for y, uid, n in archives:
        if mode not in ("fit", "fresh", "confirm") and y:
            continue
        u = endpoint(uid)
        rng = random.Random(49471 + y)
        bins = 32
        for i in range(bins):
            previous = rng.randrange(i * (n // bins), (i + 1) * (n // bins) - width)
            chooser = random.Random(180494 + y * 100 + i)
            while True:
                start = chooser.randrange(
                    i * (n // bins), (i + 1) * (n // bins) - width
                )
                if abs(start - previous) >= width:
                    break
            if mode == "fit":
                start = previous
            if mode.startswith("fresh"):
                old = start
                chooser = random.Random(749412 + y * 100 + i)
                while True:
                    start = chooser.randrange(
                        i * (n // bins), (i + 1) * (n // bins) - width
                    )
                    if min(abs(start - old), abs(start - previous)) >= width:
                        break
                occupied = [previous, old, start]
                for stage in range(2, int(mode.removeprefix("fresh") or "1") + 1):
                    chooser = random.Random(494000 + 1000 * stage + 100 * y + i)
                    while True:
                        start = chooser.randrange(
                            i * (n // bins), (i + 1) * (n // bins) - width
                        )
                        if all(abs(start - other) >= width for other in occupied):
                            occupied.append(start)
                            break
            tasks.append((y, i, start, u))
    with ThreadPoolExecutor(5) as ex:
        list(ex.map(chunk, tasks))
    rows = [
        r for f in sorted(p.glob("window_*.jsonl")) for r in map(json.loads, f.open())
    ]
    (p / "phishpedia.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(
        "windows",
        len(list(p.glob("window_*.jsonl"))),
        "cases",
        Counter(r["label"] for r in rows),
        flush=True,
    )


if __name__ == "__main__":
    main()
