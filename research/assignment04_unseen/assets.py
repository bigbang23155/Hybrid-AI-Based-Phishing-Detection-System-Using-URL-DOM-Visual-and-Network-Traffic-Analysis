from pathlib import Path
from urllib.request import build_opener, HTTPCookieProcessor, Request, urlopen
from urllib.parse import urlencode
from concurrent.futures import ThreadPoolExecutor
import shutil, sys
from lxml import html

from subjects import P


def drive(uid):
    op = build_opener(HTTPCookieProcessor())
    url = "https://drive.usercontent.google.com/download?" + urlencode(
        dict(id=uid, export="download", confirm="t")
    )
    f = op.open(url, timeout=65)
    if "text/html" in f.headers.get("Content-Type", ""):
        form = html.fromstring(f.read()).xpath("//form")[0]
        u = (
            form.get("action")
            + "?"
            + urlencode(
                {
                    i.get("name"): i.get("value", "")
                    for i in form.xpath(".//input[@name]")
                }
            )
        )
        f = op.open(u, timeout=65)
    return f


def get(t):
    n, key = t
    try:
        resp = (
            drive(key) if not key.startswith("https://") else urlopen(key, timeout=60)
        )
        with resp as r, (P / (n + ".tmp")).open("wb") as f:
            shutil.copyfileobj(r, f, 2**20)
        (P / (n + ".tmp")).rename(P / n)
        print(n, (P / n).stat().st_size, flush=True)
    except Exception as e:
        print(n, str(e)[:140], flush=True)


if __name__ == "__main__":
    entries = [
        ("ben.parquet", "1nsiCIAZoBOSs9bEEXq78Nveu6Q90SLzr"),
        ("ph.parquet", "1RVVwm0dwBvKzTenV4nnMbBEp60IYeMUO"),
    ]
    entries.extend(
        (
            d + ".idx",
            "https://data.commoncrawl.org/cc-index/collections/"
            + d
            + "/indexes/cluster.idx",
        )
        for d in ("CC-MAIN-2018-05", "CC-MAIN-2018-51")
    )
    with ThreadPoolExecutor(5) as e:
        list(e.map(get, entries))
