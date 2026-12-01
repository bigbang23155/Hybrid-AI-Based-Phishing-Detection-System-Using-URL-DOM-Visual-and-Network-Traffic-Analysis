"""Development-only paired predictions, domain uncertainty, and reliability audit."""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from scipy.stats import norm
from sklearn.metrics import average_precision_score, roc_auc_score

from research.full_model_v2.model import MODS, usable
from research.submission_v3.challenge import digest, stratum
from research.submission_v3.pipeline import infer, read_rows, write_json
from research.submission_v3.release import sha

from .features import page
from .model import (
    SEED,
    get_scores,
    inference_rows,
    native_recipes,
    predict,
    static_recipes,
)


def previous_static(previous, dir):
    rows = [
        r
        for r in read_rows(previous / "supplement.jsonl")
        if r["partition"] == "validation"
    ]
    by = {(r["shard"], r["source_row"]): r for r in rows}
    for f in sorted({r["shard"] for r in rows}):
        offset = 0
        for batch in pq.ParquetFile(dir / f).iter_batches(
            batch_size=48, columns=["url", "html"]
        ):
            for i, a in enumerate(batch.to_pylist(), offset):
                r = by.get((f, i))
                if r:
                    if digest(a["html"]) != r["html_sha256"]:
                        raise ValueError("previous HTML changed")
                    r["sem"], _, _, _ = page(a["html"], a["url"])
            offset += batch.num_rows
    return rows


def table(bundle, rows, cohort):
    rows = inference_rows(rows)
    n = len(rows)
    primary, cut, route = predict(bundle, rows)
    gs, gt, _ = predict(bundle, rows, "guarded")
    methods = {"candidate": (primary, cut), "guarded": (gs, gt)}
    for label, mode in [
        ("v31", "corrected_fusion"),
        ("v31_dom", "corrected_dom"),
        ("v31_http", "http"),
    ]:
        methods[label] = infer(bundle["previous"], rows, mode)
    si = [
        i for i, r in enumerate(rows) if "sem" in r and usable([r], ("url", "dom"))[0]
    ]
    ni = [i for i in si if "net" in rows[i] and usable([rows[i]], MODS)[0]]

    def put(name, p, t, ii):
        a = np.full(n, np.nan)
        a[ii] = p
        methods[name] = (a, t)

    if si:
        ss = static_recipes(get_scores(bundle["static"], [rows[i] for i in si]))
        for name, p in ss.items():
            put("static_" + name, p, bundle["static_cuts"][name], si)
    if ni:
        nr = native_recipes(
            get_scores(bundle["native"], [rows[i] for i in ni]),
            ss[bundle["static_key"]][[si.index(i) for i in ni]],
        )
        for name, p in nr.items():
            put("native_" + name, p, bundle["native_cuts"][name], ni)
        hk = bundle["http_key"]
        put("chosen_http", nr[hk], bundle["native_cuts"][hk], ni)
    out = []
    for method, (p, t) in methods.items():
        for i, (r, v, c) in enumerate(zip(rows, p, np.broadcast_to(t, n))):
            tag = r["features"]["dom"][0]
            out.append(
                {
                    "cohort": cohort,
                    "method": method,
                    "id": r["id"],
                    "group": r["group"],
                    "label": r["label"],
                    "stratum": stratum(tag) if tag is not None else "unknown",
                    "sector": r.get("negative_sector"),
                    "score": float(v),
                    "threshold": float(c),
                    "prediction": int(v >= c) if np.isfinite(v) else None,
                    "route": route[i] if method == "candidate" else None,
                }
            )
    return pd.DataFrame(out)


def rates(a):
    tn, fp, fn, tp = np.array(a).T

    def div(x, y):
        return np.divide(
            x, y, out=np.full(np.shape(x), np.nan, dtype=float), where=y > 0
        )

    return {
        "accuracy": div(tp + tn, tp + tn + fp + fn),
        "precision": div(tp, tp + fp),
        "recall": div(tp, tp + fn),
        "fpr": div(fp, fp + tn),
        "f1": div(2 * tp, 2 * tp + fp + fn),
    }


def ci(k, n):
    if not n:
        return np.nan, np.nan
    z = norm.ppf(0.975)
    p = k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    w = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0, mid - w), min(1, mid + w))


def counts(y, p):
    return np.column_stack(
        [
            (y == 0) & (p == 0),
            (y == 0) & (p == 1),
            (y == 1) & (p == 0),
            (y == 1) & (p == 1),
        ]
    ).astype(int)


def summarize(data, out):
    metrics = []
    sub = []
    paired = []
    bins = []
    for (co, method), attempts in data.groupby(["cohort", "method"]):
        df = attempts.dropna(subset=["prediction"])
        if df.empty:
            continue
        y = df.label.to_numpy()
        p = df.prediction.to_numpy()
        s = df.score.to_numpy()
        c = counts(y, p).sum(axis=0)
        both = len(set(y)) == 2
        metrics.append(
            dict(
                cohort=co,
                method=method,
                n=len(df),
                eligible=len(attempts),
                tn=c[0],
                fp=c[1],
                fn=c[2],
                tp=c[3],
                **rates(c),
                brier=np.mean((y - s) ** 2),
                auroc=roc_auc_score(y, s) if both else np.nan,
                average_precision=average_precision_score(y, s) if both else np.nan,
            )
        )
        for (label, level), g in df.groupby(["label", "stratum"]):
            err = int((g.label != g.prediction).sum())
            lo, hi = ci(err, len(g))
            sub.append(
                {
                    "cohort": co,
                    "method": method,
                    "label": label,
                    "stratum": level,
                    "n": len(g),
                    "errors": err,
                    "error_rate": err / len(g),
                    "wilson_low": lo,
                    "wilson_high": hi,
                }
            )
        for i in range(5):
            x = df[
                (df.score >= 0.2 * i)
                & ((df.score < 0.2 * (i + 1)) if i < 4 else (df.score <= 1))
            ]
            if len(x):
                bins.append(
                    {
                        "cohort": co,
                        "method": method,
                        "lower": 0.2 * i,
                        "n": len(x),
                        "mean_score": x.score.mean(),
                        "phishing_fraction": x.label.mean(),
                    }
                )
    for co, df in data.groupby("cohort"):
        p = df[df.method.eq("candidate")]
        for mode in [
            "v31",
            "v31_dom",
            "v31_http",
            "static_legacy_features",
            "static_dom",
            "static_size",
            "chosen_http",
            "native_native_dom",
            "native_joint_legacy",
        ]:
            a = p.merge(
                df[df.method.eq(mode)],
                on=["id", "group", "label"],
                validate="one_to_one",
                suffixes=("_c", "_b"),
            ).dropna(subset=["prediction_c", "prediction_b"])
            if a.empty:
                continue
            y = a.label.to_numpy()
            cc = counts(y, a.prediction_c.to_numpy())
            cb = counts(y, a.prediction_b.to_numpy())
            idx, g = np.unique(a.group, return_inverse=True)
            ac = np.zeros((len(idx), 4))
            ab = ac.copy()
            np.add.at(ac, g, cc)
            np.add.at(ab, g, cb)
            rng = np.random.default_rng(SEED)
            draw = rng.integers(0, len(idx), size=(3000, len(idx)))
            rc = rates(ac[draw].sum(1))
            rb = rates(ab[draw].sum(1))
            fc = a.prediction_c == a.label
            fb = a.prediction_b == a.label
            for key in ("f1", "accuracy", "fpr", "recall"):
                delta = rc[key] - rb[key]
                finite = delta[np.isfinite(delta)]
                lo, hi = (
                    np.quantile(finite, [0.025, 0.975])
                    if len(finite)
                    else (np.nan, np.nan)
                )
                paired.append(
                    {
                        "cohort": co,
                        "reference": mode,
                        "metric": key,
                        "n": len(a),
                        "groups": len(idx),
                        "delta": rates(cc.sum(0))[key] - rates(cb.sum(0))[key],
                        "ci_low": lo,
                        "ci_high": hi,
                        "bootstrap_valid": len(finite),
                        "fixed": (fc & ~fb).sum(),
                        "introduced": (~fc & fb).sum(),
                    }
                )
    for name, values in [
        ("metrics", metrics),
        ("subgroups", sub),
        ("paired_ci", paired),
        ("reliability", bins),
    ]:
        pd.DataFrame(values).to_csv(out / (name + ".csv"), index=False)


def run(model, static, native, previous, previous_shards, output, fresh=None):
    spec = json.loads((model / "freeze.json").read_text())
    if sha(model / "bundle.joblib") != spec["bundle_sha256"]:
        raise ValueError("model hash mismatch")
    b = joblib.load(model / "bundle.joblib")
    output.mkdir()
    if fresh:
        datasets = {"new_native": read_rows(fresh)}
    else:
        a = read_rows(native)
        datasets = {
            "new_static": [
                r for r in read_rows(static) if r["partition"] == "validation"
            ],
            "original": [r for r in a if r["partition"] == "validation"],
            "old_native": [r for r in a if r["partition"] == "diagnostic"],
            "old_static": previous_static(previous, previous_shards),
        }
    if spec.get("previous_diagnostic_rows"):
        datasets.pop("old_native", None)
    d = pd.concat(
        [table(b, rs, name) for name, rs in datasets.items() if rs], ignore_index=True
    )
    d.to_csv(output / "predictions.csv", index=False)
    summarize(d, output)
    write_json(
        output / "receipt.json",
        {
            "model_sha256": spec["bundle_sha256"],
            "n": {k: len(v) for k, v in datasets.items()},
            "test_evaluations": 0,
            "bootstrap": 3000,
            "seed": SEED,
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("model", "static", "native", "previous", "previous-shards", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument("--fresh", type=Path)
    run(**vars(p.parse_args()))
