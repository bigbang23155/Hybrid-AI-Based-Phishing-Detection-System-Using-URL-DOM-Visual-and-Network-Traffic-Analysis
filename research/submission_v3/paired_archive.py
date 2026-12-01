"""Retrieve already-public archived scans for a separate native four-modality challenge."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from collections import Counter
from itertools import zip_longest
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from phishing_url.url_cleaning import registered_domain
from research.full_model_v1.acquire import source_label
from research.full_model_v2.acquire import DOMAINS
from research.full_model_v2.features import (
    dom_features,
    http_features,
    url_features,
    vector,
    visual_features,
)
from research.full_model_v2.prepare import SCHEMA, image_hash
from research.urlscan_v1.client import CaptureError, Client, scan_id

from .challenge import digest, exclusions, historical_exclusions, stratum, structure

OFFICIAL = set(DOMAINS) | {
    "iana.org",
    "ietf.org",
    "rfc-editor.org",
    "w3.org",
    "icann.org",
    "isc.org",
    "kernel.org",
    "debian.org",
    "freebsd.org",
    "openbsd.org",
    "netbsd.org",
    "python.org",
    "perl.org",
    "ruby-lang.org",
    "lua.org",
    "cmake.org",
    "mesonbuild.com",
    "git-scm.com",
    "freedesktop.org",
    "x.org",
    "xfce.org",
    "gentoo.org",
    "archlinux.org",
    "alpine-linux.org",
    "busybox.net",
    "musl-libc.org",
    "ffmpeg.org",
    "imagemagick.org",
    "graphviz.org",
    "gnuplot.info",
    "rsync.samba.org",
    "samba.org",
    "wireshark.org",
    "tcpdump.org",
    "gnupg.org",
    "openvpn.net",
    "bind9.net",
    "unbound.net",
    "libpng.org",
    "libjpeg-turbo.org",
    "libsodium.org",
    "libarchive.org",
    "ncua.gov",
    "gao.gov",
    "nps.gov",
    "blm.gov",
    "sec.gov",
    "faa.gov",
    "noaa.gov",
    "weather.gov",
    "nasa.gov",
    "loc.gov",
    "usaid.gov",
    "nrc.gov",
    "ssa.gov",
    "usps.com",
    "ftc.gov",
    "nara.gov",
    "archives.gov",
    "fcc.gov",
    "federalreserve.gov",
    "irs.gov",
    "opm.gov",
    "gsa.gov",
    "dol.gov",
    "doi.gov",
    "justice.gov",
    "nist.gov",
    "usda.gov",
    "uspto.gov",
    "copyright.gov",
    "cisa.gov",
    "consumerfinance.gov",
    "nsf.gov",
    "neh.gov",
    "arts.gov",
    "usitc.gov",
    "fdic.gov",
    "frbservices.org",
    "uscourts.gov",
    "senate.gov",
    "house.gov",
    "oregon.gov",
    "ohio.gov",
    "michigan.gov",
    "mass.gov",
    "nj.gov",
    "maine.gov",
    "in.gov",
    "alaska.gov",
    "hawaii.gov",
    "mn.gov",
    "iowa.gov",
    "vermont.gov",
    "utah.gov",
    "montana.gov",
    "nebraska.gov",
    "maryland.gov",
    "wisconsin.gov",
    "idaho.gov",
    "pa.gov",
    "fl.gov",
    "az.gov",
    "nm.gov",
    "colorado.gov",
    "illinois.gov",
    "ca.gov",
    "texas.gov",
    "arizona.edu",
    "oregonstate.edu",
    "purdue.edu",
    "illinoisstate.edu",
    "uiowa.edu",
    "missouri.edu",
    "uic.edu",
    "sdsu.edu",
    "uwyo.edu",
    "uvm.edu",
    "unm.edu",
    "example.com",
    "example.org",
    "example.net",
    "info.cern.ch",
}
OFFICIAL.update(
    [
        "osc.gov",
        "nmb.gov",
        "nwtrb.gov",
        "ncpc.gov",
        "acfr.gov",
        "achp.gov",
        "usoge.gov",
        "nigc.gov",
        "sba.gov",
        "nhtsa.gov",
        "ntsb.gov",
        "fhfa.gov",
        "fiscaltreasury.gov",
        "treasurydirect.gov",
        "eeoc.gov",
        "fmcs.gov",
        "ftz.gov",
        "fcsm.gov",
        "fec.gov",
        "gpo.gov",
        "uscc.gov",
        "nepa.gov",
        "usda.gov",
        "fmc.gov",
        "pbgc.gov",
        "americorps.gov",
        "oshrc.gov",
        "usda.gov",
        "mspb.gov",
        "rrb.gov",
        "fema.gov",
        "medpac.gov",
        "uscis.gov",
        "nist.gov",
        "nrel.gov",
        "lbl.gov",
        "ornl.gov",
        "anl.gov",
        "sandia.gov",
        "pnnl.gov",
        "slac.stanford.edu",
        "fnal.gov",
        "usafa.edu",
        "usna.edu",
        "usma.edu",
        "ntia.gov",
        "nclis.gov",
        "mmc.gov",
        "hhs.gov",
        "va.gov",
        "cbp.gov",
        "tsa.gov",
        "doi.gov",
        "doleta.gov",
        "niaid.nih.gov",
        "energy.gov",
        "rockylinux.org",
        "almalinux.org",
        "opensuse.org",
        "kde.org",
        "gnome.org",
        "xfce.org",
        "haiku-os.org",
        "netbsd.org",
        "freepascal.org",
        "ocaml.org",
        "haskell.org",
        "racket-lang.org",
        "julialang.org",
        "elixir-lang.org",
        "erlang.org",
        "www.gnu.org",
        "mercurial-scm.org",
        "fossi-foundation.org",
        "openprinting.org",
        "kernelnewbies.org",
    ]
)
LIMIT = 450
TARGET = 12
WINDOW = "date:[2026-10-30 TO 2026-11-29]"


class StopArchive(Exception):
    pass


def make_index(old, supplement, output, additional=None, registry=None):
    domains, content, templates = exclusions(old, Path("."))
    images = []
    for directory in (old / "original_public_captures", old / "new_public_captures"):
        for rec in json.loads((directory / "records.json").read_text()):
            item = rec["artifacts"].get("screenshot")
            if item:
                try:
                    images.append(
                        image_hash((directory / rec["id"] / item["file"]).read_bytes())
                    )
                except (ValueError, OSError):
                    pass
    for line in supplement.read_text().splitlines():
        r = json.loads(line)
        domains.add(r["domain_sha256"])
        content.add(r["html_sha256"])
        templates.add(r["template_sha256"])
    for directory in additional or []:
        for line in (directory / "records.jsonl").read_text().splitlines():
            r = json.loads(line)
            folder = directory / scan_id(r["id"])
            scan = json.loads((folder / "result.json").read_bytes())
            domains.update(
                digest(registered_domain(u))
                for u in (scan["task"]["url"], scan["page"]["url"])
            )
            content.add(r["html_sha256"])
            templates.add(r["template_sha256"])
            images.append(image_hash((folder / "screenshot.png").read_bytes()))
    historical_domains = set()
    historical_content = set()
    historical_exclusions(Path("."), historical_domains, historical_content)
    # Ship only incremental fingerprints. The runner already has the historical registries.
    entry = {
        "domains": sorted(domains - historical_domains),
        "content": sorted(v for v in content - historical_content if v),
        "templates": sorted(templates),
        "images": sorted(set(images)),
    }
    if registry:
        import csv

        with registry.open(encoding="utf-8-sig") as fp:
            rows = list(csv.DictReader(fp))
        government = {
            r["Domain name"].lower()
            for r in rows
            if r["Domain name"].lower().endswith(".gov")
        }
        broad = {
            r["Domain name"].lower()
            for r in rows
            if "Federal" in r["Domain type"] or "State" in r["Domain type"]
        }
        keep = lambda d: d in government and digest(d) not in domains
        roots = sorted(filter(keep, broad), key=digest)[:1800]
        roots += sorted(filter(keep, government - set(roots)), key=digest)[:1500]
        entry.update(
            official_gov_domains=sorted(set(roots)),
            registry_sha256=hashlib.sha256(registry.read_bytes()).hexdigest(),
        )
    payload = gzip.compress(json.dumps(entry).encode(), mtime=0)
    output.write_text(
        json.dumps(
            {
                "request": "frozen-development-challenge-20261129",
                "window": "date:[2026-11-02 TO 2026-11-15]"
                if additional and not registry
                else WINDOW,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "fingerprints_gzip_b64": base64.b64encode(payload).decode(),
            }
        )
        + "\n"
    )


def is_control_home(url, approved):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        return False
    return (
        p.scheme == "https" and host.removeprefix("www.") in approved
        and p.path in ("", "/") and not p.query and not p.fragment
        and not p.username and not p.password and port in (None, 443)
    )


def read_index(index):
    packet = json.loads(index.read_text())
    data = base64.b64decode(packet["fingerprints_gzip_b64"], validate=True)
    if hashlib.sha256(data).hexdigest() != packet["sha256"]:
        raise ValueError("index corruption")
    entry = json.loads(gzip.decompress(data))
    domains = set(entry["domains"])
    content = set(entry["content"])
    templates = set(entry["templates"])
    images = entry["images"]
    historical_exclusions(Path("."), domains, content)
    return (
        domains,
        content,
        templates,
        images,
        set(entry.get("official_gov_domains", [])),
    )


def run(index, output, client):
    domains, content, templates, images, official_gov = read_index(index)
    config = json.loads(index.read_text())
    topup = str(config.get("protocol", "")).partition("-")[2] == "positive-topup-v1"
    controls = str(config.get("protocol", "")).partition("-")[2] == "independent-homepage-controls-v1"
    mixed = str(config.get("protocol", "")).partition("-")[2] == "public-temporal-v1"
    homepage_roots = set(config.get("homepage_roots", [])) if mixed else set()
    general = str(config.get("protocol", "")).partition("-")[2] == "stratified-dev-v1" or topup or controls or mixed
    window = config.get("window", WINDOW)
    cells = Counter()
    control_cells = Counter()
    if topup:
        for level, n in config["starting_positive_cells"].items():
            cells[1, level] = n
    strata = ("simple", "middle", "complex")

    def full(label):
        if (topup and label == 0) or (controls and label == 1):
            return True
        return (
            all(cells[label, level] >= 12 for level in strata)
            if general
            else counts[label] >= TARGET
        )

    allowed = {WINDOW, "date:[2026-11-02 TO 2026-11-15]"}
    if mixed:
        allowed.update({"date:[2026-10-30 TO 2026-11-12]", "date:[2026-11-16 TO 2026-11-28]"})
    if window not in allowed:
        raise ValueError("unsupported window")
    output.mkdir(mode=0o700)
    stats = Counter()
    counts = Counter()
    rows = []
    queries = []
    stop = "candidates_exhausted"

    def get(path):
        try:
            return client.get(path).body
        except CaptureError as exc:
            stats[exc.code] += 1
            if exc.status in (401, 403, 429) or exc.code in (
                "request_budget_exhausted",
                "retry_deferred",
            ):
                raise StopArchive(exc.code) from None
            return b""

    def search(q):
        raw = get(
            "/api/v1/search/?"
            + urlencode(
                {
                    "q": q
                    + " AND task.visibility:public AND page.status:200 AND "
                    + window,
                    "size": 100,
                }
            )
        )
        results = json.loads(raw).get("results", []) if raw else []
        queries.append({"q": q, "returned": len(results)})
        return results

    try:
        negatives = []
        positives = []
        if topup:
            for days in (
                "2026-10-30 TO 2026-11-06",
                "2026-11-07 TO 2026-11-14",
                "2026-11-15 TO 2026-11-21",
                "2026-11-22 TO 2026-11-29",
            ):
                for clause in (
                    "task.source:openphish",
                    "task.source:phishtank",
                    "task.tags:phishing",
                ):
                    for lo, hi in ((40, 89), (90, 180), (181, 500)):
                        positives.extend(
                            search(
                                f"{clause} AND stats.requests:[{lo} TO {hi}] AND date:[{days}]"
                            )
                        )
        elif controls:
            approved = sorted(official_gov, key=digest)
            for i in range(0, len(approved), 60):
                negatives.extend(search(
                    "page.apexDomain:(" + " OR ".join(approved[i:i+60])
                    + ") AND stats.requests:[1 TO 500]"
                ))
        elif general:
            approved = sorted(official_gov, key=digest)
            for i in range(0, len(approved), 60):
                negatives.extend(
                    search(
                        "page.apexDomain:("
                        + " OR ".join(approved[i : i + 60])
                        + ") AND stats.requests:[1 TO 500]"
                    )
                )
            for clause in (
                "task.source:openphish",
                "task.source:phishtank",
                "task.tags:phishing",
            ):
                for lo, hi in ((1, 12), (13, 35), (36, 75), (76, 150), (151, 500)):
                    positives.extend(
                        search(f"{clause} AND stats.requests:[{lo} TO {hi}]")
                    )
        elif official_gov:
            ds = sorted(official_gov, key=digest)
            for i in range(0, len(ds), 60):
                negatives.extend(
                    search(
                        "page.apexDomain:("
                        + " OR ".join(ds[i : i + 60])
                        + ") AND stats.requests:[1 TO 25]"
                    )
                )
        else:
            ds = sorted(
                d
                for d in OFFICIAL
                if digest(registered_domain("https://" + d)) not in domains
            )
            for i in range(0, len(ds), 9):
                hosts = [x for d in ds[i : i + 9] for x in (d, "www." + d)]
                negatives.extend(
                    search(
                        "task.domain.keyword:("
                        + " OR ".join(hosts)
                        + ") AND stats.requests:<30"
                    )
                )
            for clause in (
                "task.source:openphish",
                "task.source:phishtank",
                "task.tags:phishing",
            ):
                for lo, hi in ((25, 55), (55, 110), (110, 180), (180, 400)):
                    positives.extend(
                        search(
                            clause
                            + " AND stats.requests:["
                            + str(lo)
                            + " TO "
                            + str(hi)
                            + "]"
                        )
                    )

        def order(hits):
            seen = set()
            out = []
            pool = {}
            for h in hits:
                u = h.get("_id")
                domain = registered_domain(h.get("page", {}).get("url", ""))
                if controls and not all(is_control_home((h.get(k) or {}).get("url", ""), official_gov) for k in ("page","task")):
                    continue
                if not u or u in seen or not domain or digest(domain) in domains:
                    continue
                seen.add(u)
                pool.setdefault(domain, []).append(h)
            for group in pool.values():
                group.sort(key=lambda h: digest(h["_id"]))
            for depth in range(3):
                for domain in sorted(pool, key=digest):
                    if depth < len(pool[domain]):
                        out.append(pool[domain][depth])
            return out

        for pair in zip_longest(order(negatives), order(positives)):
            if full(0) and (full(1) if general or not official_gov else True):
                stop = "quotas_reached"
                break
            for label, h in enumerate(pair):
                if h is None or full(label):
                    continue
                uid = scan_id(h["_id"])
                start = h["task"]["url"]
                end = h["page"]["url"]
                dh = {digest(registered_domain(x)) for x in (start, end)}
                host = urlsplit(start).hostname or ""
                if dh & domains:
                    continue
                publisher_home = (mixed and not label and registered_domain(start) in homepage_roots)
                if (controls or publisher_home) and not all(is_control_home(x, official_gov) for x in (start, end)):
                    continue
                if label == 0 and (
                    (
                        registered_domain(start) not in official_gov
                        if official_gov
                        else host.removeprefix("www.") not in OFFICIAL
                    )
                    or host != urlsplit(end).hostname
                ):
                    continue
                try:
                    html = get("/dom/" + uid + "/")
                    if not html or len(html) > 2 * 1024 * 1024:
                        continue
                    markup = html.decode("utf-8-sig")
                    th, tags = structure(markup)
                    bucket = stratum(tags)
                    if official_gov and (
                        tags < 5
                        or any(
                            t in markup[:14000].lower()
                            for t in (
                                "<title>access denied",
                                "<title>404",
                                "<title>just a moment",
                                "<title>service unavailable",
                            )
                        )
                    ):
                        stats["error_or_empty_page"] += 1
                        continue
                    if (
                        cells[label, bucket] >= 12
                        if general
                        else (
                            (label == 0 and bucket != "simple")
                            or (label == 1 and bucket != "complex")
                        )
                    ):
                        stats["other_complexity"] += 1
                        continue
                    if mixed and label == 0 and control_cells[publisher_home, bucket] >= 6:
                        stats["control_source_stratum_full"] += 1
                        continue
                    ch = hashlib.sha256(html).hexdigest()
                    if ch in content or th in templates:
                        stats["known_markup"] += 1
                        continue
                    raw = get("/api/v1/result/" + uid + "/")
                    if not raw:
                        continue
                    j = json.loads(raw)
                    if (
                        j["task"]["uuid"] != uid
                        or j["task"]["url"] != start
                        or j["page"]["url"] != end
                        or j["task"]["visibility"] != "public"
                        or not 200 <= int(j["page"]["status"]) < 300
                    ):
                        continue
                    if label and source_label(j, 1) != 1:
                        stats["no_phishing_verdict"] += 1
                        continue
                    if not label and any(
                        v.get("malicious") is True
                        for v in j.get("verdicts", {}).values()
                        if isinstance(v, dict)
                    ):
                        continue
                    screenshot = get("/screenshots/" + uid + ".png")
                    if not screenshot:
                        continue
                    visual = visual_features(screenshot)
                    im = image_hash(screenshot)
                    if any((im ^ h).bit_count() <= 4 for h in images):
                        stats["near_image"] += 1
                        continue
                    dom = dom_features(markup, end)
                    if stratum(dom["tag_count"]) != bucket:
                        continue
                    features = {
                        m: vector(m, values)
                        for m, values in {
                            "url": url_features(start),
                            "dom": dom,
                            "visual": visual,
                            "http": http_features(j),
                        }.items()
                    }
                    folder = output / uid
                    folder.mkdir()
                    for name, data in [
                        ("dom.html", html),
                        ("result.json", raw),
                        ("screenshot.png", screenshot),
                    ]:
                        (folder / name).write_bytes(data)
                    rows.append(
                        {
                            "schema": SCHEMA,
                            "partition": "validation",
                            "id": uid,
                            "group": digest(registered_domain(end)),
                            "label": label,
                            "label_source": "urlscan_phishing_verdict"
                            if label
                            else "uci_benign_homepage_archive_agreement" if controls or publisher_home
                            else "official_page_assumed_benign",
                            "features": features,
                            "stratum": bucket,
                            "html_sha256": ch,
                            "template_sha256": th,
                            "image_sha256": hashlib.sha256(screenshot).hexdigest(),
                            "result_sha256": hashlib.sha256(raw).hexdigest(),
                            "captured_at": j["task"]["time"],
                        }
                    )
                    images.append(im)
                    domains.update(dh)
                    templates.add(th)
                    content.add(ch)
                    cells[label, bucket] += 1
                    if mixed and not label:
                        control_cells[publisher_home, bucket] += 1
                    counts[label] += 1
                    print(
                        "accepted counts",
                        dict(counts),
                        "requests",
                        client.requests,
                        flush=True,
                    )
                except (
                    ValueError,
                    KeyError,
                    OSError,
                    TypeError,
                    AttributeError,
                ) as exc:
                    stats["failed_" + type(exc).__name__] += 1
    except StopArchive as e:
        stop = str(e)
    finally:
        (output / "records.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows)
        )
        (output / "receipt.json").write_text(
            json.dumps(
                {
                    "window": window,
                    "quotas": TARGET,
                    "requests": client.requests,
                    "counts": dict(counts),
                    "strata_counts": {str(k): v for k, v in cells.items()},
                    "screening": dict(stats),
                    "queries": queries,
                    "stop": stop,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    for cmd, names in [
        ("index", ("old", "supplement", "output")),
        ("collect", ("index", "output")),
    ]:
        q = sub.add_parser(cmd)
        if cmd == "index":
            q.add_argument("--additional", type=Path, nargs="+")
            q.add_argument("--registry", type=Path)
        for name in names:
            q.add_argument("--" + name, type=Path, required=True)
    a = vars(p.parse_args())
    mode = a.pop("mode")
    if mode == "index":
        make_index(**a)
    else:
        run(
            **a,
            client=Client(
                os.environ.pop("URLSCAN_API_KEY", ""),
                request_limit=LIMIT,
                interval=1.5,
                attempts=2,
            ),
        )
