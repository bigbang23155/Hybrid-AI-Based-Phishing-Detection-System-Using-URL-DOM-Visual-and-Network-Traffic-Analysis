"""Fit fusion and comparator cutoffs only on grouped training predictions."""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from research.submission_v3.pipeline import read_rows

from .evaluate import counts, rates
from .model import SEED, estimator, get_scores, matrix
from .public_fit import SPECS, scores

WEIGHTS = (0.25, 0.5, 0.75)
CUTS = (0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65)


def remove_overlap(rows, static_rows):
    known = {
        k: {r[k] for r in static_rows}
        for k in ("group", "template_sha256", "html_sha256")
    }
    return [r for r in rows if not any(r[k] in vals for k, vals in known.items())]


def choose(y, strata, alternatives):
    picks = []
    for weight, values in alternatives.items():
        for cut in CUTS:
            good = (values >= cut) == y
            cells = [
                good[(y == label) & (strata == s)].mean()
                for label in (0, 1)
                for s in ("simple", "middle", "complex")
                if np.any((y == label) & (strata == s))
            ]
            balanced = 0.5 * (good[y == 0].mean() + good[y == 1].mean())
            objective = 0.5 * float(np.mean(cells)) + 0.5 * float(balanced)
            picks.append((objective, -abs(cut - 0.5), -abs(weight - 0.5), cut, weight))
    _, _, _, cut, weight = max(picks)
    return weight, cut


def score_heads(static_heads, native_heads, rows, policy):
    st = get_scores(static_heads, rows)
    nc = scores(native_heads, rows)
    w = policy["static_weight"]
    return {
        "native_dom": nc["dom"],
        "publisher_dom": st["dom"],
        "fixed_native_fusion": nc["fusion"],
        "static_context": st["context105"],
        "cross_source_fusion": w * st["context105"] + (1 - w) * nc["fusion"],
    }


def run(static, temporal, output):
    output.mkdir()
    all_static = read_rows(static / "rows.jsonl")
    raw_tr = read_rows(temporal / "train.jsonl")
    raw_va = read_rows(temporal / "validation.jsonl")
    # Native heads already trained on raw_tr. A validation case sharing any static
    # group's domain or content cannot serve in the paired comparison.
    tr = remove_overlap(raw_tr, all_static)
    va = remove_overlap(raw_va, all_static)
    if set(r["group"] for r in tr) & set(r["group"] for r in va):
        raise ValueError("domain overlap")
    static_heads = joblib.load(static / "static_heads.joblib")["heads"]
    native_heads = joblib.load(temporal / "model/heads.joblib")
    y = np.array([r["label"] for r in tr])
    lv = np.array([r["stratum"] for r in tr])
    groups = np.array([r["group"] for r in tr])
    n = min(5, int(np.bincount(y, minlength=2).min()))
    if n < 2:
        raise ValueError("insufficient training domains")
    cv = StratifiedGroupKFold(n_splits=n, shuffle=True, random_state=SEED)
    oof = {k: np.full(len(tr), np.nan) for k in ("dom", "fusion")}
    ledger = []
    for fold, (train, held) in enumerate(cv.split(y, y, groups)):
        train_rows = [tr[i] for i in train]
        held_rows = [tr[i] for i in held]
        if len(np.unique(y[train])) < 2:
            raise ValueError("one-class fitting fold")
        h = {
            k: estimator(f).fit(matrix(train_rows, rep), y[train])
            for k, (rep, f) in SPECS.items()
        }
        p = scores(h, held_rows)
        for k in oof:
            oof[k][held] = p[k]
        ledger.extend({"group": tr[i]["group"], "fold": fold} for i in held)
    if not all(np.isfinite(a).all() for a in oof.values()):
        raise ValueError("incomplete out-of-fold predictions")
    st = get_scores(static_heads, tr)
    w, cut = choose(
        y, lv, {w: w * st["context105"] + (1 - w) * oof["fusion"] for w in WEIGHTS}
    )
    cutoffs = {"cross_source_fusion": cut}
    for k, v in (
        ("native_dom", oof["dom"]),
        ("publisher_dom", st["dom"]),
        ("fixed_native_fusion", oof["fusion"]),
        ("static_context", st["context105"]),
    ):
        cutoffs[k] = choose(y, lv, {0.5: v})[1]
    recipe = {
        "static_weight": w,
        "thresholds": cutoffs,
        "training": len(tr),
        "validation": len(va),
        "overlap_removed": {
            "training": len(raw_tr) - len(tr),
            "validation": len(raw_va) - len(va),
        },
        "folds": n,
        "seed": SEED,
        "test_evaluations": 0,
    }
    recipe["static_sha256"] = json.loads((static / "manifest.json").read_bytes())[
        "weights_sha256"
    ]
    recipe["native_sha256"] = json.loads(
        (temporal / "model/manifest.json").read_bytes()
    )["weights_sha256"]
    (output / "policy.json").write_text(json.dumps(recipe, indent=2))
    pd.DataFrame(ledger).to_csv(output / "folds.csv", index=False)
    val = score_heads(static_heads, native_heads, va, recipe)
    y = np.array([r["label"] for r in va])
    pred = []
    summary = []
    if len(np.unique(y)) != 2:
        raise ValueError("both validation labels required")
    for name, v in val.items():
        dec = v >= cutoffs[name]
        cm = counts(y, dec).sum(0)
        info = {
            "model": name,
            "n": len(y),
            "cutoff": cutoffs[name],
            "tn": int(cm[0]),
            "fp": int(cm[1]),
            "fn": int(cm[2]),
            "tp": int(cm[3]),
            **{k: float(x) for k, x in rates(cm).items()},
        }
        summary.append(info)
        for r, s, d in zip(va, v, dec):
            pred.append(
                {
                    "group": r["group"],
                    "label": r["label"],
                    "sector": r["sector"],
                    "stratum": r["stratum"],
                    "model": name,
                    "score": s,
                    "prediction": int(d),
                    "cutoff": cutoffs[name],
                }
            )
        print("BLEND_METRIC", json.dumps(info))
    draw = np.random.default_rng(SEED).integers(0, len(y), (3000, len(y)))
    fusion = val["cross_source_fusion"] >= cutoffs["cross_source_fusion"]
    a = counts(y, fusion)
    pairs = []
    for name, v in val.items():
        if name == "cross_source_fusion":
            continue
        dec = v >= cutoffs[name]
        b = counts(y, dec)
        lo, hi = np.nanquantile(
            rates(a[draw].sum(1))["f1"] - rates(b[draw].sum(1))["f1"], [0.025, 0.975]
        )
        record = {
            "reference": name,
            "delta": float(rates(a.sum(0))["f1"] - rates(b.sum(0))["f1"]),
            "low": lo,
            "high": hi,
            "fixed": int(((dec != y) & (fusion == y)).sum()),
            "introduced": int(((dec == y) & (fusion != y)).sum()),
        }
        pairs.append(record)
        print("BLEND_PAIR", json.dumps(record))
    for name, table in (("metrics", summary), ("predictions", pred), ("paired", pairs)):
        pd.DataFrame(table).to_csv(output / (name + ".csv"), index=False)
    print("BLEND_RECIPE", json.dumps(recipe))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ("static", "temporal", "output"):
        p.add_argument("--" + arg, type=Path, required=True)
    run(**vars(p.parse_args()))
