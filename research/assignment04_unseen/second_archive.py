"""Independent coverage check. Check recorded time before retaining a hit; never contact submitted websites."""

import json, time, sys
from datetime import datetime
from urllib.request import Request, urlopen
from urllib.parse import urlencode, urlsplit
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from subjects import P, R, read, key
from evidence import site
from train_replay import report_csv


def lookup(row):
    dest = P / "wayback" / (row["id"] + ".json")
    if dest.exists():
        return json.loads(dest.read_text())
    out = dict(
        id=row["id"], group=key(row["domain"]), state="lookup_failed", timestamp=""
    )
    url = "https://archive.org/wayback/available?" + urlencode(
        dict(url=row["domain"] + "/", timestamp="20180101")
    )
    try:
        with urlopen(Request(url), timeout=12) as resp:
            snap = (
                json.loads(resp.read(65536))
                .get("archived_snapshots", {})
                .get("closest")
            )
        if not snap:
            out["state"] = "no_returned_snapshot"
        elif not snap.get("available") or str(snap.get("status")) != "200":
            out["state"] = "unusable"
        else:
            stamp = snap["timestamp"]
            datetime.strptime(stamp, "%Y%m%d%H%M%S")
            raw = snap["url"].split("/web/", 1)[1].split("/", 1)[1]
            if site(urlsplit(raw).hostname or "") != row["domain"]:
                out["state"] = "different_site"
            elif stamp >= "20190101000000":
                out["state"] = "only_later_returned"
            else:
                out.update(state="dated_record", timestamp=stamp)
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        pass
    dest.write_text(json.dumps(out))
    return out


def main():
    (P / "wayback").mkdir(exist_ok=True)
    rows = sorted(
        (r for r in read(P / "cohort.jsonl") if r["panel"] == "new"),
        key=lambda x: x["id"],
    )
    with ThreadPoolExecutor(3) as ex:
        out = list(ex.map(lookup, rows))
    (R / "release/results").mkdir(exist_ok=True, parents=True)
    report_csv(R / "release/results/wayback_coverage.csv", out)


if __name__ == "__main__":
    main()
