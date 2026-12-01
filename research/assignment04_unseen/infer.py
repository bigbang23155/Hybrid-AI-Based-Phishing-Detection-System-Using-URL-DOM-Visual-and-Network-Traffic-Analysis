"""Predict on an offline capture, saved URL + HTML, or screenshot. No live page fetch."""

import argparse, json, joblib
from pathlib import Path
from datetime import datetime, timezone
from evidence import surface, glimpse, key, site
from urllib.parse import urlsplit
from learner import history_vector, score, predict
from routing import decision


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--capture", type=Path)
    p.add_argument("--url")
    p.add_argument("--html", type=Path)
    p.add_argument("--screenshot", type=Path)
    p.add_argument("--as-of", help="UTC capture time as YYYYMMDDHHMMSS")
    p.add_argument("--history-dir", type=Path, help="offline output from history.py")
    args = p.parse_args()
    models = args.root / "model"
    m = joblib.load(models / "unseen.joblib")
    asof = args.as_of
    if args.capture:
        if args.url or args.screenshot or args.html:
            p.error("capture already supplies URL, screenshot and HTML")
        ss = json.loads((args.capture / "result.json").read_bytes())
        args.url = ss["page"]["url"]
        args.html = args.capture / "dom.html"
        args.screenshot = args.capture / "screenshot.png"
        if ss["task"]["uuid"] != args.capture.name:
            p.error("capture identifier mismatch")
        if not args.screenshot.exists():
            args.screenshot = None
        if not args.html.exists():
            args.html = None
            args.url = None
        if ss.get("task", {}).get("time"):
            asof = (
                datetime.fromisoformat(ss["task"]["time"].replace("Z", "+00:00"))
                .astimezone(timezone.utc)
                .strftime("%Y%m%d%H%M%S")
            )
    if bool(args.url) != bool(args.html):
        p.error("URL and saved HTML must be supplied together")
    if not args.html and not args.screenshot:
        p.error("supply a capture, URL and saved HTML, or screenshot")
    if args.history_dir and not asof:
        p.error("an as-of timestamp is required to use history")
    if asof:
        datetime.strptime(asof, "%Y%m%d%H%M%S")
    row = (
        surface(args.html.read_text("utf-8-sig", errors="replace"), args.url)
        if args.html
        else {}
    )
    if args.screenshot:
        from research.full_model_v2.features import visual_features, FEATURES

        img = args.screenshot.read_bytes()
        raw = visual_features(img)
        row.update(
            visual=glimpse(img)[0], global_pixels=[raw[k] for k in FEATURES["visual"]]
        )
    if not args.html:
        s = predict(m["views"], row, "views")
        return dict(
            route="image_only",
            score=s,
            prediction=int(s >= 0.5),
            requires_evidence=True,
            disposition="needs_more_evidence",
            evidence="screenshot",
        )
    import numpy as np

    rank = bytes.fromhex(key(row["domain"]))[:12]
    ranked = bool(np.any(np.load(models / "historical_rank_keys.npy") == np.void(rank)))
    full = None
    if args.capture:
        from native import four_score

        full, http = four_score(
            args.capture, joblib.load(models / "frozen_four.joblib")
        )
    if not row["login"] or ranked:
        if full is not None:
            return dict(
                route="existing_four" if args.screenshot else "url_dom_http",
                score=(1 + full) / 2,
                prediction=int(full >= 0),
                http_score=http,
            )
        return dict(route="outside_unranked_login", prediction=None)
    snaps = []
    for crawl in ("CC-MAIN-2018-05", "CC-MAIN-2018-51"):
        f = (
            args.history_dir / (key(row["domain"]) + "." + crawl + ".json")
            if args.history_dir
            else None
        )
        entry = json.loads(f.read_text()) if f and f.exists() else None
        if (
            entry
            and entry.get("record")
            and site(urlsplit(entry["record"]["url"]).hostname or "") != row["domain"]
        ):
            raise ValueError(
                "Prior archive record belongs to a different registrable domain"
            )
        snaps.append(entry)
    row["history"], state, hits, html = history_vector(
        row, snaps, asof or "00000000000000"
    )
    scor = score(m, row)
    s = scor["selected"]
    guard = decision(
        s, scor.get("two_views"), (full + 1) / 2 if full is not None else None
    )
    return dict(
        route=(
            "four_with_login_branch"
            if args.screenshot
            else "url_dom_http_with_login_branch"
        )
        if full is not None
        else "unranked_login",
        **guard,
        history_state=state,
        prior_crawls=hits,
        old_html=html,
        components=scor,
        **({"http_score": http} if full is not None else {}),
    )


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
