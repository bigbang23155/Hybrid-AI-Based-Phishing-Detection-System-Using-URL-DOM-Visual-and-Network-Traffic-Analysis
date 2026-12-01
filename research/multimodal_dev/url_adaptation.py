"""Train and test a multisource lexical fallback without opening the reserved test."""

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import FEATURES, url_features, vector
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import read_index
from research.submission_v3.pipeline import read_rows

from .commercial_controls import UCI_SHA
from .evaluate import counts, rates
from .model import SEED, estimator


def choose_pool(source, excluded):
    data = {}
    classes = defaultdict(set)
    if hashlib.sha256(source.read_bytes()).hexdigest() != UCI_SHA:
        raise ValueError("unexpected publisher CSV")
    with source.open(encoding="utf-8-sig", newline="") as f:
        for entry in csv.DictReader(f):
            u = entry["URL"].strip()
            try:
                parsed = urlsplit(u)
                domain = registered_domain(u)
                if not domain:
                    continue
                group = digest(domain)
                if (
                    parsed.scheme not in ("http", "https")
                    or not parsed.hostname
                    or group in excluded
                ):
                    continue
            except (ValueError, UnicodeError):
                continue
            lab = 1 - int(entry["label"])
            classes[group].add(lab)
            identifier = digest(u)
            if group not in data or identifier < data[group][0]:
                data[group] = (
                    identifier,
                    u,
                    lab,
                    int(parsed.scheme == "https"),
                    int(parsed.path not in ("", "/")),
                )
    records = [(g, *v) for g, v in data.items() if len(classes[g]) == 1]
    # Remove a superset of the original 5,000-domain uniform transfer sample.
    # Keep the smaller matched-sensitivity sample as prior development exposure.
    records.sort(key=lambda r: digest("uci-domain-protocol-494:" + r[0]))
    records = records[10000:]
    records.sort(key=lambda r: digest("multisource-lexical-calibration-494:" + r[0]))
    held = records[:5000]
    groups = {r[0] for r in held}
    train = []
    for label in (0, 1):
        candidates = [r for r in records[5000:] if r[3] == label and r[0] not in groups]
        train.extend(candidates[:2500])

    def make(rows, partition):
        return [
            {
                "id": r[1],
                "group": r[0],
                "label": r[3],
                "source": "uci",
                "partition": partition,
                "features": vector("url", url_features(r[2])),
            }
            for r in rows
        ]

    return make(train, "train"), make(held, "validation")


def risk(y, pred, publishers):
    stats = []
    for pub in ("uci", "phreshphish"):
        ix = publishers == pub
        tn, fp, fn, tp = counts(y[ix], pred[ix]).sum(0)
        stats.append((fp / (tn + fp), 0.5 * (tn / (tn + fp) + tp / (tp + fn))))
    return max(v[0] for v in stats), min(v[1] for v in stats)


def run(source, static, output):
    output.mkdir()
    phresh = read_rows(static / "rows.jsonl")
    excluded, *_ = read_index(Path("research/multimodal_dev/topup_request.json"))
    excluded |= {r["group"] for r in phresh}
    tr, va = choose_pool(source, excluded)
    for r in phresh:
        item = {k: r[k] for k in ("id", "group", "partition", "label")}
        item.update(source="phreshphish", features=r["features"]["url"])
        (tr if r["partition"] == "train" else va).append(item)
    if set(r["group"] for r in tr) & set(r["group"] for r in va):
        raise ValueError("domain overlap")
    with (output / "cohort.jsonl").open("w") as fp:
        for r in tr + va:
            fp.write(json.dumps(r) + "\n")
    X = np.asarray([r["features"] for r in tr], dtype=float)
    y = np.asarray([r["label"] for r in tr])
    pubs = np.asarray([r["source"] for r in tr])
    groups = np.asarray([r["group"] for r in tr])
    xy = np.array([p + str(i) for p, i in zip(pubs, y)])
    cv = StratifiedGroupKFold(5, shuffle=True, random_state=SEED)
    folds = list(cv.split(X, xy, groups))
    weights = np.zeros(len(y))
    for src in np.unique(pubs):
        for label in (0, 1):
            ix = (pubs == src) & (y == label)
            weights[ix] = len(y) / (4 * ix.sum())
    schemes = np.array(
        [
            "https" not in f.lower() and "scheme" not in f.lower()
            for f in FEATURES["url"]
        ]
    )
    best = None
    choices = []
    for use_all, mask in [(False, schemes), (True, np.ones(X.shape[1], dtype=bool))]:
        for family in ("lr", "et", "hgb"):
            pred = np.full(len(y), np.nan)
            for ti, vi in folds:
                m = estimator(family)
                m.fit(
                    X[ti][:, mask],
                    y[ti],
                    **{m.steps[-1][0] + "__sample_weight": weights[ti]},
                )
                pred[vi] = m.predict_proba(X[vi][:, mask])[:, 1]
            if not np.isfinite(pred).all():
                raise ValueError("incomplete OOF scores")
            for cut in (0.35, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80):
                fpr, bal = risk(y, pred >= cut, pubs)
                obj = (
                    fpr <= 0.20,
                    bal if fpr <= 0.20 else -fpr,
                    bal,
                    -abs(cut - 0.5),
                    not use_all,
                )
                choices.append(
                    {
                        "family": family,
                        "all_features": use_all,
                        "threshold": cut,
                        "worst_fpr": fpr,
                        "worst_balanced_accuracy": bal,
                        "meets_fpr_target": bool(fpr <= 0.20),
                    }
                )
                if best is None or obj > best[0]:
                    best = (obj, family, mask.copy(), cut)
    _, fam, mask, cut = best
    selected = estimator(fam)
    selected.fit(X[:, mask], y, **{selected.steps[-1][0] + "__sample_weight": weights})
    package = {
        "model": selected,
        "mask": mask,
        "threshold": cut,
        "feature_names": FEATURES["url"],
    }
    joblib.dump(package, output / "url_only.joblib", compress=3)
    prev = joblib.load(static / "static_heads.joblib")
    _, old = prev["heads"]["url"]
    old_cut = prev["thresholds"]["url"]
    vv = np.asarray([r["features"] for r in va], dtype=float)
    results = []
    per = []
    pairs = []
    candidate = selected.predict_proba(vv[:, mask])[:, 1]
    restored = joblib.load(output / "url_only.joblib")
    np.testing.assert_allclose(
        candidate,
        restored["model"].predict_proba(vv[:, restored["mask"]])[:, 1],
        atol=1e-12,
    )
    earlier = old.predict_proba(vv)[:, 1]
    for pub in ("phreshphish", "uci"):
        ix = np.asarray([r["source"] == pub for r in va])
        labels = np.asarray([r["label"] for r in va])[ix]
        decisions = []
        for name, v, t in [
            ("phresh_only_url", earlier, old_cut),
            ("multisource_url", candidate, cut),
        ]:
            d = v[ix] >= t
            decisions.append(d)
            cm = counts(labels, d).sum(0)
            record = {
                "source": pub,
                "model": name,
                "n": len(d),
                "fp": int(cm[1]),
                "fn": int(cm[2]),
                **{k: float(v) for k, v in rates(cm).items()},
            }
            results.append(record)
            print("URL_METRIC", json.dumps(record))
            for r, z in zip(np.asarray(va, dtype=object)[ix], v[ix]):
                per.append(
                    {
                        "id": r["id"],
                        "group": r["group"],
                        "source": pub,
                        "label": r["label"],
                        "model": name,
                        "score": z,
                        "threshold": t,
                        "prediction": int(z >= t),
                    }
                )
        rng = np.random.default_rng(SEED)
        prior = counts(labels, decisions[0])
        new = counts(labels, decisions[1])
        deltas = []
        for _ in range(30):
            draw = rng.integers(0, len(labels), (100, len(labels)))
            deltas.extend(
                rates(new[draw].sum(1))["f1"] - rates(prior[draw].sum(1))["f1"]
            )
        lo, hi = np.nanquantile(deltas, [0.025, 0.975])
        pairs.append(
            {
                "source": pub,
                "delta_f1": float(rates(new.sum(0))["f1"] - rates(prior.sum(0))["f1"]),
                "low": lo,
                "high": hi,
            }
        )
    for name, records in (
        ("metrics", results),
        ("predictions", per),
        ("selection", choices),
        ("paired_f1", pairs),
    ):
        pd.DataFrame(records).to_csv(output / (name + ".csv"), index=False)
    receipt = {
        "training": len(tr),
        "validation": len(va),
        "family": fam,
        "cutoff": cut,
        "features": int(mask.sum()),
        "known_source_validation": True,
        "threshold_fit": "train-only group out-of-fold",
        "test_evaluations": 0,
        "weights_sha256": hashlib.sha256(
            (output / "url_only.joblib").read_bytes()
        ).hexdigest(),
    }
    (output / "manifest.json").write_text(json.dumps(receipt, indent=2))
    print("URL_RECEIPT", json.dumps(receipt))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for n in ("source", "static", "output"):
        p.add_argument("--" + n, type=Path, required=True)
    run(**vars(p.parse_args()))
