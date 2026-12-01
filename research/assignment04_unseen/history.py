"""Passive, time-bounded CDX and WARC lookup. Reads only the public Common Crawl store."""

import gzip, io, json, hashlib, bisect, time, random, sys, threading, os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlsplit
from lxml import etree
from evidence import surface, key

CRAWLS = ["CC-MAIN-2018-05", "CC-MAIN-2018-51"]
HOST = "https://data.commoncrawl.org/"
LIMIT = 2
locks = [threading.Lock() for i in range(251)]


def getpart(url, start, size):
    if not 0 < size <= 3000000:
        raise ValueError("range exceeds bound")
    for attempt in range(3):
        try:
            with urlopen(
                Request(
                    (url if attempt == 1 else url + f"?a04part={start}-{size}"),
                    headers={"Range": f"bytes={start}-{start + size - 1}"},
                ),
                timeout=20,
            ) as r:
                if r.status != 206 or not r.headers.get("Content-Range", "").startswith(
                    f"bytes {start}-{start + size - 1}/"
                ):
                    raise ValueError("range mismatch")
                raw = r.read(size + 1)
                if len(raw) != size:
                    raise ValueError("short response")
                return raw
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(0.2 * (attempt + 1))


def block(root, crawl, row):
    filename, offs, n, *_ = row.split(b"\t")[1:]
    file = root / "blocks" / (crawl + "-" + filename.decode() + "-" + offs.decode())
    with locks[int(offs) % len(locks)]:
        if file.exists():
            return file.read_bytes()
        url = f"{HOST}cc-index/collections/{crawl}/indexes/" + filename.decode()
        raw = getpart(url, int(offs), int(n))
        gzip.decompress(raw)
        tmp = file.with_name(file.name + ".tmp." + str(os.getpid()))
        tmp.write_bytes(raw)
        tmp.replace(file)
        return raw


def snapshot(root, crawl, keys, rows, domain):
    p = b",".join(reversed(domain.encode("idna").split(b"."))) + b")/"
    lo = max(0, bisect.bisect_left(keys, p) - 1)
    end = bisect.bisect_right(keys, p[:-1] + b"0")  # '/' sorts directly before '0'.
    matches = []
    error = False
    for row in rows[lo : min(end, lo + LIMIT)]:
        try:
            for line in gzip.decompress(block(root, crawl, row)).splitlines():
                if not line.startswith(p):
                    continue
                _, stamp, entry = line.split(b" ", 2)
                v = json.loads(entry)
                if (
                    v.get("status") == "200"
                    and v.get("mime", "").startswith("text/html")
                    and stamp.startswith(b"2018")
                ):
                    matches.append(dict(v, ts=stamp.decode()))
        except (OSError, ValueError, EOFError, KeyError):
            error = True
    chosen = (
        min(
            matches,
            key=lambda v: (len(urlsplit(v["url"]).path), len(v["url"]), v["ts"]),
        )
        if matches
        else None
    )
    return dict(
        state="hit"
        if matches
        else "error"
        if error
        else "bounded"
        if end - lo > LIMIT
        else "no_root_hit",
        partial=bool(error or end - lo > LIMIT),
        hits=len(matches),
        record=chosen,
    )


def historical_html(rec):
    if not rec:
        return None
    if not rec.get("filename", "").startswith("crawl-data/"):
        return None
    try:
        data = getpart(HOST + rec["filename"], int(rec["offset"]), int(rec["length"]))
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            warc = gz.read(1700000)
        _, http = warc.split(b"\r\n\r\n", 1)
        headers, body = http.split(b"\r\n\r\n", 1)
        if not headers.startswith(b"HTTP/"):
            return None
        if b"content-encoding: gzip" in headers.lower():
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                body = gz.read(1500000)
        if (
            b"<html" not in body[:100000].lower()
            and b"<title" not in body[:100000].lower()
        ):
            return None
        v = surface(body, rec["url"])
        return dict(
            title_tokens=v["title_tokens"],
            dom=v["dom"],
            login=v["login"],
            sha256=hashlib.sha256(body).hexdigest(),
            timestamp=rec["ts"],
        )
    except (OSError, ValueError, EOFError, KeyError, etree.LxmlError, UnicodeError):
        return None


def main(root, domains):
    (root / "blocks").mkdir(exist_ok=True)
    (root / "history").mkdir(exist_ok=True)
    for crawl in os.environ.get("A04_CRAWLS", ",".join(CRAWLS)).split(","):
        subset = [
            d
            for d in domains
            if (
                not (root / "history" / f"{key(d)}.{crawl}.json").exists()
                or os.getenv("A04_RETRY") == "1"
                and json.loads(
                    (root / "history" / f"{key(d)}.{crawl}.json").read_text()
                )["state"]
                == "error"
            )
        ]
        if not subset:
            continue
        rows = (root / (crawl + ".idx")).read_bytes().splitlines()
        keys = [r.partition(b"\t")[0] for r in rows]

        def one(d):
            r = snapshot(root, crawl, keys, rows, d)
            if crawl == CRAWLS[-1]:
                r["old_html"] = historical_html(r["record"])
            dest = root / "history" / f"{key(d)}.{crawl}.json"
            temp = dest.with_suffix(".tmp." + str(os.getpid()))
            temp.write_text(json.dumps(r))
            temp.replace(dest)

        with ThreadPoolExecutor(int(os.environ.get("A04_WORKERS", "24"))) as exc:
            list(exc.map(one, subset))
        print(crawl, len(subset), flush=True)
        del keys, rows


if __name__ == "__main__":
    root = Path(sys.argv[1])
    domains = sorted(set(Path(sys.argv[2]).read_text().splitlines()))
    main(root, domains)
