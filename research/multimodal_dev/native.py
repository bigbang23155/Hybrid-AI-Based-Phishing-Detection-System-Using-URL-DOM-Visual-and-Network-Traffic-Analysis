"""Enrich existing evidence offline and verify the provenance of new captures."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np

from phishing_url.url_cleaning import registered_domain
from research.full_model_v1.acquire import source_label
from research.full_model_v2.features import http_features, vector, visual_features
from research.full_model_v2.prepare import image_hash
from research.submission_v3.challenge import digest, stratum, structure
from research.submission_v3.paired_archive import read_index
from research.submission_v3.pipeline import read_rows

from .cohort import Duplicates
from .features import page, static_vectors, traffic


def write(path, rows):
    path.write_text("".join(json.dumps(r, allow_nan=False) + "\n" for r in rows))


def enrich(r, markup, scan):
    if markup is not None:
        r["sem"], r["visible_hash"], r["sketch"], r["struct_size"] = page(
            markup, scan["page"]["url"]
        )
    r["net"] = traffic(scan)
    r["domain_sha256"] = digest(registered_domain(scan["page"]["url"]))
    r["submitted_sha256"] = digest(registered_domain(scan["task"]["url"]))
    return r


def historical(old, prev, out):
    out.mkdir(exist_ok=False)
    records = read_rows(old / "cohort/development.jsonl")
    byid = {r["id"]: r for r in records}
    captured = []
    for directory in (old / "original_public_captures", old / "new_public_captures"):
        for meta in json.loads((directory / "records.json").read_text()):
            r = byid.get(meta["id"])
            if r is None:
                continue
            folder = directory / r["id"]
            arts = meta["artifacts"]
            if "result" not in arts:
                continue
            scan = json.loads((folder / arts["result"]["file"]).read_bytes())
            markup = (
                (folder / arts["dom"]["file"]).read_text(encoding="utf-8-sig")
                if "dom" in arts
                else None
            )
            if scan["task"]["uuid"] != r["id"]:
                raise ValueError("capture identity mismatch")
            captured.append(enrich(r, markup, scan))
    for name in ["authenticated_captures", "benign_data", "wave2_data"]:
        directory = prev / name
        for r in read_rows(directory / "records.jsonl"):
            r["partition"] = (
                "train" if name == "authenticated_captures" else "diagnostic"
            )
            folder = directory / r["id"]
            scan = json.loads((folder / "result.json").read_bytes())
            captured.append(
                enrich(r, (folder / "dom.html").read_text(encoding="utf-8-sig"), scan)
            )
    if len({r["id"] for r in captured}) != len(captured):
        raise ValueError("duplicate")
    write(out / "rows.jsonl", captured)


def confirm(directory, static, native, output):
    domains, contents, templates, images, approved = read_index(
        Path("research/multimodal_dev/native_request.json")
    )
    seen = Duplicates()
    for r in read_rows(static) + read_rows(native):
        domains.update([r.get("domain_sha256"), r.get("submitted_sha256")])
        contents.add(r.get("html_sha256"))
        templates.add(r.get("template_sha256"))
        if "sketch" in r:
            seen.add(r.get("visible_hash"), r["sketch"], r["struct_size"])
    accepted = []
    excluded = []
    orientation_drift = {}
    for r in read_rows(directory / "records.jsonl"):
        folder = directory / r["id"]
        for file, key in [
            ("dom.html", "html_sha256"),
            ("screenshot.png", "image_sha256"),
            ("result.json", "result_sha256"),
        ]:
            if hashlib.sha256((folder / file).read_bytes()).hexdigest() != r[key]:
                raise ValueError("raw hash mismatch")
        scan = json.loads((folder / "result.json").read_bytes())
        markup = (folder / "dom.html").read_text(encoding="utf-8-sig")
        im = (folder / "screenshot.png").read_bytes()
        start = scan["task"]["url"]
        end = scan["page"]["url"]
        if (
            scan["task"]["uuid"] != r["id"]
            or scan["task"]["time"] != r["captured_at"]
            or scan["task"]["visibility"] != "public"
            or not 200 <= int(scan["page"]["status"]) < 300
        ):
            raise ValueError("capture provenance")
        if r["label"]:
            if source_label(scan, 1) != 1:
                raise ValueError("phishing provenance")
        elif (
            registered_domain(end) not in approved
            or urlsplit(start).hostname != urlsplit(end).hostname
            or any(
                t.get("malicious") is True
                for t in scan.get("verdicts", {}).values()
                if isinstance(t, dict)
            )
        ):
            raise ValueError("negative provenance")
        enrich(r, markup, scan)
        ds = {r["domain_sha256"], r["submitted_sha256"]}
        th, tags = structure(markup)
        ih = image_hash(im)
        if (
            th != r["template_sha256"]
            or r["stratum"] != stratum(tags)
            or r["group"] != r["domain_sha256"]
        ):
            raise ValueError("record mismatch")
        if (
            ds & domains
            or th in templates
            or r["html_sha256"] in contents
            or any((ih ^ h).bit_count() <= 4 for h in images)
            or (r["visible_hash"] and r["visible_hash"] in seen.visible)
            or seen.near(r["sketch"], r["struct_size"])
        ):
            excluded.append(r["id"])
            continue
        _u, d, _, _, _, _ = static_vectors(markup, end)
        from research.full_model_v2.features import url_features

        for k, values in [
            ("url", vector("url", url_features(start))),
            ("dom", d),
            ("visual", vector("visual", visual_features(im))),
            ("http", vector("http", http_features(scan))),
        ]:
            actual = np.array(values, dtype=float)
            remote = np.array(r["features"][k], dtype=float)
            # Normalized gradient bins can exchange a tiny weight for a pixel
            # on an orientation boundary across CPU implementations. Verify the
            # image hash first and check every other feature with the strict tolerance.
            if k == "visual":
                from research.full_model_v2.features import FEATURES

                bins = np.array(
                    [
                        name.startswith("gradient_orientation_")
                        for name in FEATURES["visual"]
                    ]
                )
                np.testing.assert_allclose(
                    actual[~bins], remote[~bins], rtol=1e-7, atol=1e-9, equal_nan=True
                )
                np.testing.assert_allclose(
                    actual[bins], remote[bins], rtol=0, atol=1e-4
                )
                np.testing.assert_allclose(
                    actual[bins].sum(), remote[bins].sum(), rtol=0, atol=1e-9
                )
                diff = float(np.max(np.abs(actual[bins] - remote[bins])))
                if diff > 1e-9:
                    orientation_drift[r["id"]] = diff
            else:
                np.testing.assert_allclose(
                    actual, remote, rtol=1e-7, atol=1e-9, equal_nan=True
                )
            r["features"][k] = values
        r["negative_sector"] = (
            "academic"
            if r["label"] == 0 and not registered_domain(end).endswith(".gov")
            else "government"
            if r["label"] == 0
            else None
        )
        domains.update(ds)
        contents.add(r["html_sha256"])
        templates.add(th)
        images.append(ih)
        seen.add(r["visible_hash"], r["sketch"], r["struct_size"])
        accepted.append(r)
    output.mkdir()
    write(output / "rows.jsonl", accepted)
    (output / "screen.json").write_text(
        json.dumps(
            {
                "received": len(accepted) + len(excluded),
                "retained": len(accepted),
                "excluded_ids": excluded,
                "orientation_bin_max_abs_drift_by_case": orientation_drift,
                "scoring_vectors": "re-extracted on local CPU from hash-verified bytes",
                "reason": "overlap with prior and fresh cohorts or near duplicate",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(dest="cmd", required=True)
    for cmd, args in [
        ("historical", ["old", "prev", "out"]),
        ("confirm", ["directory", "static", "native", "output"]),
    ]:
        sub = commands.add_parser(cmd)
        for a in args:
            sub.add_argument("--" + a, type=Path, required=True)
    a = vars(p.parse_args())
    cmd = a.pop("cmd")
    (historical if cmd == "historical" else confirm)(**a)
