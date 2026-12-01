"""Unrelated publisher, URL-only transfer with and without coarse source-bias matching."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import FEATURES, url_features, vector
from research.full_model_v2.prepare import SCHEMA
from research.submission_v3.challenge import digest
from research.submission_v3.paired_archive import read_index
from research.submission_v3.pipeline import read_rows, write_json
from research.submission_v3.release import sha

from .evaluate import ci, counts, rates
from .model import predict
from .predict import load_model

SOURCE_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"


def run(source, static, native, fresh, model, output):
    if sha(source) != SOURCE_HASH:
        raise ValueError("unexpected UCI source revision")
    excluded, *_ = read_index(Path("research/multimodal_dev/native_request.json"))
    for f in (static, native, fresh):
        for r in read_rows(f):
            excluded.update(
                [r.get("group"), r.get("domain_sha256"), r.get("submitted_sha256")]
            )
    domain_labels = defaultdict(set)
    selected = {}
    n = 0
    with source.open(encoding="utf-8-sig", newline="") as fp:
        for a in csv.DictReader(fp):
            n += 1
            url = a["URL"].strip()
            try:
                s = urlsplit(url)
                dom = registered_domain(url)
            except ValueError:
                continue
            if (
                not dom
                or s.scheme not in ("http", "https")
                or a["label"] not in ("0", "1")
            ):
                continue
            key = digest(dom)
            y = 1 - int(a["label"])
            if key in excluded:
                continue
            domain_labels[key].add(y)
            rid = digest(url)
            if key not in selected or rid < selected[key][0]:
                selected[key] = (
                    rid,
                    url,
                    y,
                    int(s.scheme == "https"),
                    int(s.path not in ("", "/")),
                )
    candidates = [(k, *v) for k, v in selected.items() if len(domain_labels[k]) == 1]
    candidates.sort(key=lambda z: digest("uci-domain-protocol-494:" + z[0]))
    subsets = {"uniform_domains": candidates[:5000]}
    cells = defaultdict(list)
    for row in candidates:
        cells[row[-2], row[-1], row[3]].append(row)
    matching = []
    for https in (0, 1):
        for inner in (0, 1):
            k = min(500, len(cells[https, inner, 0]), len(cells[https, inner, 1]))
            for y in (0, 1):
                matching += cells[https, inner, y][:k]
    subsets["matched_scheme_path"] = matching
    unique = {r[0]: r for subset in subsets.values() for r in subset}
    rows = []
    features = []
    for group, (domain, rid, url, label, https, inner) in unique.items():
        v = vector("url", url_features(url))
        f = {k: [None] * len(vs) for k, vs in FEATURES.items()}
        f["url"] = v
        rows.append(
            {
                "schema": SCHEMA,
                "id": rid,
                "group": group,
                "partition": "inference",
                "features": f,
            }
        )
        features.append(v)
    b = load_model(model)
    s, c, _ = predict(b, rows)
    z = b["static"]["url"][1].predict_proba(np.asarray(features, dtype=float))[:, 1]
    by = {r["group"]: i for i, r in enumerate(rows)}
    pred = []
    metrics = []
    for co, subset in subsets.items():
        for m, sv, cut in [
            ("integrated_url_fallback", s, c),
            ("research_url_head", z, np.repeat(b["static_cuts"]["url"], len(rows))),
        ]:
            ix = [by[r[0]] for r in subset]
            truth = np.array([r[3] for r in subset])
            values = sv[ix]
            decision = values >= cut[ix]
            cm = counts(truth, decision).sum(0)
            lo, hi = ci(int(cm[1]), int(cm[0] + cm[1]))
            metrics.append(
                dict(
                    sample=co,
                    method=m,
                    n=len(ix),
                    tn=cm[0],
                    fp=cm[1],
                    fn=cm[2],
                    tp=cm[3],
                    **rates(cm),
                    fpr_ci_low=lo,
                    fpr_ci_high=hi,
                )
            )
            for r, v, k in zip(subset, values, cut[ix]):
                pred.append(
                    {
                        "sample": co,
                        "method": m,
                        "group": r[0],
                        "id": r[1],
                        "label": r[3],
                        "https": r[4],
                        "inner": r[5],
                        "score": v,
                        "threshold": k,
                        "prediction": int(v >= k),
                    }
                )
    output.mkdir()
    pd.DataFrame(metrics).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(pred).to_csv(output / "predictions.csv", index=False)
    write_json(
        output / "intake.json",
        {
            "source": "UCI 967 PhiUSIIL, Prasad & Chandra, Companion paper DOI 10.1016/j.cose.2023.103545",
            "uri": "https://archive.ics.uci.edu/static/public/967/data.csv",
            "sha256": SOURCE_HASH,
            "source_rows": n,
            "eligible_pure_domains": len(candidates),
            "domains_mixed_labels_excluded": sum(
                len(v) > 1 for v in domain_labels.values()
            ),
            "source_label_map": {"0": "phishing", "1": "benign"},
            "distinct_scored": len(rows),
            "matched_cells": {str(k): len(v) for k, v in cells.items()},
            "groups_per_analysis": {k: len(v) for k, v in subsets.items()},
            "sample_overlap": len(subsets["uniform_domains"])
            + len(matching)
            - len(rows),
            "notes": "Uniform over eligible domains, not operational traffic. Matching within HTTPS and inner-page status uses at most 500 per class per cell. Both are URL-only.",
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("source", "static", "native", "fresh", "model", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    run(**vars(p.parse_args()))
