"""Train fixed heads and evaluate identical temporal, domain-disjoint native captures."""

import argparse
import hashlib
import json
from itertools import combinations
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.submission_v3.pipeline import read_rows

from .evaluate import ci, counts, rates
from .model import SEED, estimator, matrix

SPECS = {
    "url": ("url", "lr"),
    "dom": ("domsem", "et"),
    "visual": ("visual", "et"),
    "http20": ("http20", "lr"),
    "http42": ("http", "lr"),
    "http54": ("httpplus", "lr"),
    "http54_tree": ("httpplus", "et"),
    "joint": ("joint", "et"),
}


def scores(models, rows):
    s = {k: m.predict_proba(matrix(rows, SPECS[k][0]))[:, 1] for k, m in models.items()}
    http = (s["http20"] + s["http54"] + s["http54_tree"]) / 3
    s["fusion"] = 0.40 * s["joint"] + 0.40 * http + 0.20 * s["dom"]
    return s


def run(data, output):
    train = read_rows(data / "train.jsonl")
    val = read_rows(data / "validation.jsonl")
    if (
        not train
        or not val
        or any(r["partition"] != "train" for r in train)
        or any(r["partition"] != "validation" for r in val)
    ):
        raise ValueError("missing or invalid partitions")
    if set(r["group"] for r in train) & set(r["group"] for r in val):
        raise ValueError("domain overlap")
    if max(r["captured_at"] for r in train) >= min(r["captured_at"] for r in val):
        raise ValueError("temporal overlap")
    if len(set(r["label"] for r in train)) < 2 or len(set(r["label"] for r in val)) < 2:
        raise ValueError("two classes required in both windows")
    output.mkdir()
    x = np.array([r["label"] for r in train])
    heads = {
        k: estimator(algo).fit(matrix(train, r), x) for k, (r, algo) in SPECS.items()
    }
    joblib.dump(heads, output / "heads.joblib", compress=3)
    s = scores(heads, val)
    check = scores(joblib.load(output / "heads.joblib"), val)
    for k in s:
        np.testing.assert_allclose(s[k], check[k], rtol=0, atol=1e-12)
    y = np.array([r["label"] for r in val])
    methods = {}
    rows, summary, sub, paired = [], [], [], []
    for k, values in s.items():
        decisions = values >= 0.5
        methods[k] = decisions
        cm = counts(y, decisions).sum(0)
        summary.append(
            {
                "model": k,
                "n": len(val),
                "tn": int(cm[0]),
                "fp": int(cm[1]),
                "fn": int(cm[2]),
                "tp": int(cm[3]),
                **{key: float(v) for key, v in rates(cm).items()},
            }
        )
        for r, v, d in zip(val, values, decisions):
            rows.append(
                {
                    "case": r["id"],
                    "group": r["group"],
                    "label": r["label"],
                    "stratum": r["stratum"],
                    "sector": r["sector"],
                    "model": k,
                    "score": float(v),
                    "threshold": 0.5,
                    "prediction": int(d),
                }
            )
        for axis in ("stratum", "sector"):
            for label in (0, 1):
                for cell in sorted({r[axis] for r in val}):
                    ix = np.array(
                        [r[axis] == cell and r["label"] == label for r in val]
                    )
                    if not ix.any():
                        continue
                    bad = int((decisions[ix] != label).sum())
                    lo, hi = ci(bad, int(ix.sum()))
                    sub.append(
                        {
                            "axis": axis,
                            "cell": cell,
                            "label": label,
                            "model": k,
                            "n": int(ix.sum()),
                            "errors": bad,
                            "rate": bad / ix.sum(),
                            "ci_low": lo,
                            "ci_high": hi,
                        }
                    )
    group, inverse = np.unique([r["group"] for r in val], return_inverse=True)
    draws = np.random.default_rng(SEED).integers(0, len(group), (3000, len(group)))
    boots = {}
    for k, d in methods.items():
        m = np.zeros((len(group), 4))
        np.add.at(m, inverse, counts(y, d))
        boots[k] = rates(m[draws].sum(axis=1))["f1"]
    for a, b in combinations(methods, 2):
        good_a = methods[a] == y
        good_b = methods[b] == y
        delta = boots[b] - boots[a]
        lo, hi = np.nanquantile(delta, [0.025, 0.975])
        paired.append(
            {
                "left": a,
                "right": b,
                "right_minus_left_f1": float(
                    rates(counts(y, methods[b]).sum(0))["f1"]
                    - rates(counts(y, methods[a]).sum(0))["f1"]
                ),
                "ci_low": lo,
                "ci_high": hi,
                "only_left_correct": int((good_a & ~good_b).sum()),
                "only_right_correct": int((good_b & ~good_a).sum()),
                "both_wrong": int((~good_a & ~good_b).sum()),
            }
        )
    for name, table in (
        ("predictions", rows),
        ("metrics", summary),
        ("subgroups", sub),
        ("paired", paired),
    ):
        pd.DataFrame(table).to_csv(output / (name + ".csv"), index=False)
    manifest = {
        "training": len(train),
        "validation": len(val),
        "complete_heads": len(heads),
        "threshold": 0.5,
        "weights_sha256": hashlib.sha256(
            (output / "heads.joblib").read_bytes()
        ).hexdigest(),
        "input_sha256": {
            s: hashlib.sha256((data / (s + ".jsonl")).read_bytes()).hexdigest()
            for s in ("train", "validation")
        },
        "training_spec": SPECS,
        "score_replay": True,
        "test_evaluations": 0,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print("PUBLIC_FIT", json.dumps(manifest))
    for r in summary:
        print("PUBLIC_METRIC", json.dumps(r))
    for r in sub:
        if r["model"] == "fusion":
            print("PUBLIC_CELL", json.dumps(r))
    for r in paired:
        if (r["left"], r["right"]) in {
            ("dom", "fusion"),
            ("http20", "http54"),
            ("http42", "http54"),
            ("http54", "fusion"),
        }:
            print("PUBLIC_PAIR", json.dumps(r))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for n in ("data", "output"):
        p.add_argument("--" + n, type=Path, required=True)
    run(**vars(p.parse_args()))
