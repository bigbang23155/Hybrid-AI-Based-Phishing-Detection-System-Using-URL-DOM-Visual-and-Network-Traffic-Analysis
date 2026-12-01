import json, gzip, sys
from pathlib import Path
import pyarrow.parquet as pq
from lxml import etree
from evidence import surface, key
from urllib.parse import urlsplit
from phishing_url.url_cleaning import registered_domain


def main(root):
    out = (root / "public_dom.jsonl").open("w")
    for y, f in enumerate(["ben", "ph"]):
        seen = set()
        p = pq.ParquetFile(root / (f + ".parquet"))
        for b in p.iter_batches(
            columns=["URL", "full_html", "folder_name"], batch_size=20
        ):
            for row in b.to_pylist():
                url = (row["URL"] or "").strip()
                markup = row["full_html"] or ""
                if len(markup) > 2000000 or "<input" not in markup.lower():
                    continue
                try:
                    d = registered_domain(url)
                    if (
                        d in seen
                        or not d
                        or urlsplit(url).scheme not in ("http", "https")
                    ):
                        continue
                    v = surface(markup, url)
                    if not v["login"]:
                        continue
                    v.update(
                        url=url,
                        domain=d,
                        id=key("Phish360/" + row["folder_name"])[:22],
                        y=y,
                        source="Phish360",
                    )
                    out.write(json.dumps(v) + "\n")
                    seen.add(d)
                except (ValueError, UnicodeError, etree.LxmlError):
                    continue
        out.flush()
        print(f, len(seen), flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
