"""Train visual and URL/image heads on hash-checked public screenshots."""

import argparse
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from urllib.parse import quote

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.model_selection import StratifiedGroupKFold

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import url_features, vector, visual_features
from research.full_model_v2.prepare import image_hash
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import read_index
from research.submission_v3.pipeline import read_rows

from .evaluate import counts, rates
from .model import SEED, estimator

REVISION = "757b719a5f348e393103ec0eee9f41f5bd26c0ad"
SOURCE = (
    "https://huggingface.co/datasets/shresthsamyak/phishing-website-screenshots/resolve/"
    + REVISION
    + "/"
)


def capture_metadata(blocked):
    response = requests.get(SOURCE + "metadata.csv", timeout=60)
    response.raise_for_status()
    receipt = hashlib.sha256(response.content).hexdigest()
    records = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
    labels = defaultdict(set)
    eligible = defaultdict(list)
    for r in records:
        try:
            url = r["url"]
            last = r["final_url"]
            if not url or not last:
                continue
            group = registered_domain(last)
            first = registered_domain(url)
            label = int(r["label"])
            if not group or not first or label not in (0, 1):
                continue
            labels[group].add(label)
            if group != first or digest(group) in blocked:
                continue
            if r["status_code"] != "200" or any(
                r[k].lower() != "false"
                for k in ("is_blank", "is_captcha", "is_error_page")
            ):
                continue
            path = PurePosixPath(r["file_name"])
            if (
                path.is_absolute()
                or ".." in path.parts
                or path.suffix.lower() != ".png"
                or path.parts[0] != ("phishing" if label else "legitimate")
            ):
                continue
            if not r["timestamp"] or r["timestamp"][:10] >= "2026-10-30":
                continue
            eligible[group].append(
                (digest(r["file_name"]), str(path), url, label, r["timestamp"])
            )
        except (KeyError, UnicodeError, ValueError):
            continue
    cases = []
    for g, items in eligible.items():
        if len(labels[g]) == 1:
            rid, filename, url, label, date = min(items)
            cases.append(
                {
                    "id": rid,
                    "filename": filename,
                    "url": url,
                    "label": label,
                    "group": digest(g),
                    "date": date,
                }
            )
    cases.sort(key=lambda r: digest("paired-screenshot-494:" + r["group"]))
    frame = {k: sum(r["label"] == k for r in cases) for k in (0, 1)}
    limit = min(300, frame[0], frame[1])
    sampled = []
    for label in (0, 1):
        sampled.extend([r for r in cases if r["label"] == label][:limit])
    return sampled, len(records), receipt, frame


def extract(r):
    try:
        with requests.get(
            SOURCE + quote(r["filename"], safe="/"), timeout=(10, 40), stream=True
        ) as reply:
            if reply.status_code == 429:
                raise RuntimeError("publisher rate limit")
            reply.raise_for_status()
            chunks = []
            total = 0
            for block in reply.iter_content(65536):
                total += len(block)
                if total > 8 * 1024 * 1024:
                    return None
                chunks.append(block)
        raw = b"".join(chunks)
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            return None
        return {
            "id": r["id"],
            "group": r["group"],
            "label": r["label"],
            "date": r["date"],
            "source": "screenshots",
            "features": {
                "url": vector("url", url_features(r["url"])),
                "visual": vector("visual", visual_features(raw)),
            },
            "image_sha256": hashlib.sha256(raw).hexdigest(),
            "image_phash": image_hash(raw),
        }
    except (requests.RequestException, ValueError, OSError):
        return None


def matrix(rows, kind):
    return np.array(
        [
            r["features"]["visual"]
            + (r["features"]["url"] if kind == "url_visual" else [])
            for r in rows
        ],
        dtype=float,
    )


def run(static, temporal, output):
    output.mkdir()
    past, _, _, reference, _ = read_index(
        Path("research/multimodal_dev/topup_request.json")
    )
    base = read_rows(temporal / "train.jsonl")
    later = read_rows(temporal / "validation.jsonl")
    for r in base + later:
        r["source"] = "archive"
    past.update(r["group"] for r in read_rows(static / "rows.jsonl") + base + later)
    seen_sha = {r["image_sha256"] for r in base + later}
    near = list(reference)
    intake, n, meta_hash, frame = capture_metadata(past)
    rejected = Counter()
    accepted = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for row in pool.map(
            extract, sorted(intake, key=lambda r: digest("visual-dedup:" + r["group"]))
        ):
            if row is None:
                rejected["missing_or_unsupported"] += 1
                continue
            if row["image_sha256"] in seen_sha or any(
                (row["image_phash"] ^ h).bit_count() <= 4 for h in near
            ):
                rejected["duplicate"] += 1
                continue
            seen_sha.add(row["image_sha256"])
            near.append(row["image_phash"])
            accepted.append(row)
    tr = list(base)
    va = list(later)
    for label in (0, 1):
        cell = sorted(
            (r for r in accepted if r["label"] == label),
            key=lambda r: digest("visual-split-494:" + r["group"]),
        )
        if len(cell) < 8:
            raise ValueError(
                "insufficient verified screenshot domains in one class: "
                + str(len(cell))
            )
        cut = max(1, len(cell) // 4)
        va.extend(cell[:cut])
        tr.extend(cell[cut:])
    if {r["group"] for r in tr} & {r["group"] for r in va}:
        raise ValueError("domain overlap")
    with (output / "url_image_pairs.jsonl").open("w") as fp:
        for split, data in (("train", tr), ("validation", va)):
            for r in data:
                fp.write(
                    json.dumps(
                        {
                            "id": r["id"],
                            "group": r["group"],
                            "label": r["label"],
                            "source": r["source"],
                            "partition": split,
                            "image_sha256": r["image_sha256"],
                            "features": {
                                k: r["features"][k] for k in ("url", "visual")
                            },
                        }
                    )
                    + "\n"
                )
    y = np.array([r["label"] for r in tr])
    pub = np.array([r["source"] for r in tr])
    groups = np.array([r["group"] for r in tr])
    strata = [s + str(i) for s, i in zip(pub, y)]
    folds = list(
        StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(
            y, strata, groups
        )
    )
    wt = np.array(
        [len(y) / (4 * np.sum((pub == s) & (y == l))) for s, l in zip(pub, y)]
    )
    trained = {}
    selection = []
    for kind in ("visual", "url_visual"):
        best = None
        X = matrix(tr, kind)
        for family in ("lr", "et", "hgb"):
            pred = np.full(len(tr), np.nan)
            for ti, vi in folds:
                m = estimator(family)
                m.fit(X[ti], y[ti], **{m.steps[-1][0] + "__sample_weight": wt[ti]})
                pred[vi] = m.predict_proba(X[vi])[:, 1]
            if not np.isfinite(pred).all():
                raise ValueError("incomplete folds")
            for cut in (0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65):
                ok = (pred >= cut) == y
                ba = [
                    np.mean([ok[(pub == s) & (y == i)].mean() for i in (0, 1)])
                    for s in ("archive", "screenshots")
                ]
                objective = (min(ba), np.mean(ba), -abs(cut - 0.5))
                selection.append(
                    {
                        "head": kind,
                        "family": family,
                        "cutoff": cut,
                        "minimum_source_balanced_accuracy": min(ba),
                    }
                )
                if best is None or objective > best[0]:
                    best = (objective, family, cut)
        _, family, cut = best
        m = estimator(family)
        m.fit(X, y, **{m.steps[-1][0] + "__sample_weight": wt})
        trained[kind] = (m, cut)
    native = joblib.load(temporal / "model/heads.joblib")["visual"]
    joblib.dump(trained, output / "visual_models.joblib", compress=3)
    reloaded = joblib.load(output / "visual_models.joblib")
    metrics = []
    predictions = []
    for name, src in (
        ("archive_previously_inspected", "archive"),
        ("publisher_domain_holdout", "screenshots"),
    ):
        items = [r for r in va if r["source"] == src]
        labels = np.array([r["label"] for r in items])
        scores = {
            "native_visual": (native.predict_proba(matrix(items, "visual"))[:, 1], 0.5)
        }
        for k, (m, cut) in trained.items():
            v = m.predict_proba(matrix(items, k))[:, 1]
            np.testing.assert_allclose(
                v, reloaded[k][0].predict_proba(matrix(items, k))[:, 1], atol=1e-12
            )
            scores[k] = (v, cut)
        for k, (v, cut) in scores.items():
            cm = counts(labels, v >= cut).sum(0)
            rec = {
                "cohort": name,
                "head": k,
                "n": len(items),
                "positive": int(labels.sum()),
                "fp": int(cm[1]),
                "fn": int(cm[2]),
                **{z: float(a) for z, a in rates(cm).items()},
            }
            metrics.append(rec)
            print("VISUAL_METRIC", json.dumps(rec))
            for r, s in zip(items, v):
                predictions.append(
                    {
                        "id": r["id"],
                        "group": r["group"],
                        "label": r["label"],
                        "cohort": name,
                        "head": k,
                        "score": s,
                        "threshold": cut,
                        "prediction": int(s >= cut),
                    }
                )
    for name, rows in (
        ("metrics", metrics),
        ("predictions", predictions),
        ("training_selection", selection),
    ):
        pd.DataFrame(rows).to_csv(output / (name + ".csv"), index=False)
    receipt = {
        "publisher_revision": REVISION,
        "metadata_sha256": meta_hash,
        "source_rows": n,
        "eligible_domains": frame,
        "attempted": len(intake),
        "accepted": len(accepted),
        "rejections": dict(rejected),
        "new_phishing_domains": sum(r["label"] for r in accepted),
        "training": len(tr),
        "validation": len(va),
        "weights_sha256": hashlib.sha256(
            (output / "visual_models.joblib").read_bytes()
        ).hexdigest(),
        "reserved_test_evaluations": 0,
        "raw_screenshots_redistributed": False,
    }
    (output / "manifest.json").write_text(json.dumps(receipt, indent=2))
    print("VISUAL_RECEIPT", json.dumps(receipt))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ("static", "temporal", "output"):
        p.add_argument("--" + arg, type=Path, required=True)
    run(**vars(p.parse_args()))
