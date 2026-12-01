"""Submission candidates and paired development evaluation on two distinct cohorts."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from research.full_model_v2.features import BASE_WIDTH
from research.full_model_v2.model import SEED, at, fit, score, validate
from research.full_model_v2.model import predict as previous_predict

from .challenge import stratum

SPECS = {
    "dom": ("dom", "random_forest", False),
    "url": ("url", "random_forest", False),
    "visual": ("visual", "extra_trees", False),
    "http_old": ("http", "logistic_regression", True),
    "http_extended": ("http", "logistic_regression", False),
    "http_traffic": ("http", "logistic_regression", False),
    "http_headers": ("http", "logistic_regression", False),
}
HTTP_WEIGHTS = {
    "http_old": 0.0,
    "http_shrink25": 0.25,
    "http_shrink50": 0.5,
    "http_extended": 1.0,
}
HTTP_BLOCKS = {"http_traffic": range(30, 37), "http_headers": range(37, 42)}
HTTP_NAMES = set(HTTP_WEIGHTS) | set(HTTP_BLOCKS)


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def write_json(path, value):
    path.write_text(json.dumps(value, allow_nan=False, indent=2) + "\n")


def fit_heads(rows):
    heads = {}
    for name, (mod, family, base) in SPECS.items():
        training = rows
        if name in HTTP_BLOCKS:
            keep = set(range(BASE_WIDTH["http"])) | set(HTTP_BLOCKS[name])
            training = [
                dict(
                    r,
                    features=dict(
                        r["features"],
                        http=[
                            v if i in keep else None
                            for i, v in enumerate(r["features"]["http"])
                        ],
                    ),
                )
                for r in rows
            ]
        heads[name] = fit(training, (mod,), family, base)
        if heads[name] is None:
            raise ValueError(f"Insufficient training evidence for {name}")
    return heads


def capture_scores(heads, rows):
    return pd.DataFrame({name: score(est, rows) for name, est in heads.items()})


def http_scores(raw):
    old = raw.http_old.to_numpy()
    new = raw.http_extended.to_numpy()
    values = {key: (1 - w) * old + w * new for key, w in HTTP_WEIGHTS.items()}
    values.update({key: raw[key].to_numpy() for key in HTTP_BLOCKS})
    return values


def average(scores, weights):
    x = np.column_stack(scores)
    den = np.isfinite(x) @ np.array(weights)
    return np.divide(
        np.nan_to_num(x) @ np.array(weights),
        den,
        out=np.full(len(x), np.nan),
        where=den > 0,
    )


def candidates(raw, http):
    d = raw.dom.to_numpy()
    u = raw.url.to_numpy()
    v = raw.visual.to_numpy()
    aux = average([u, v, http], [2, 1, 2])
    complete_dom = np.isfinite(d)
    base = np.where(complete_dom, d, aux)
    weighted = average([d, u, v, http], [4, 2, 1, 2])
    gate = np.where(complete_dom & (np.abs(d - 0.5) >= 0.22), d, weighted)
    aux_count = np.sum(np.isfinite(np.column_stack([u, v, http])), axis=1)
    consensus = np.where(
        complete_dom
        & (aux_count >= 2)
        & (np.abs(aux - 0.5) > 0.3)
        & (np.abs(d - 0.5) < 0.25),
        aux,
        base,
    )
    anchored = average([d, u, v, http], [9, 1, 1, 1])
    full = np.isfinite(np.column_stack([d, u, v, http])).all(axis=1)
    partial = average([d, u, v, http], [2, 2, 1, 1])
    return {
        "availability_blend": np.where(full, anchored, partial),
        "dom_anchored": anchored,
        "dom_first": base,
        "confidence_gate": gate,
        "consensus": consensus,
        "weighted": weighted,
    }


def rank(y, scores, thresholds=(0.4, 0.45, 0.5, 0.55, 0.6)):
    seq = []
    for name, s in scores.items():
        for t in thresholds:
            r = at(y, s, t)
            seq.append(
                (
                    r["f1"],
                    r["balanced_accuracy"],
                    r["precision"],
                    -abs(t - 0.5),
                    -r["brier"],
                    name,
                    float(t),
                )
            )
    best = max(seq)
    return best[-2:]


def cohort_table(rows, methods, cohort):
    y = np.array([r["label"] for r in rows])
    tables = []
    details = []
    for name, (s, t) in methods.items():
        threshold = np.broadcast_to(t, (len(y),))
        if len(s) != len(y):
            raise ValueError("score length")
        dec = np.where(np.isfinite(s), s >= threshold, np.nan)
        met = at(y, dec, 0.5)
        raw = at(y, s, 0.5)
        for key in ("roc_auc", "brier", "average_precision"):
            if key in raw:
                met[key] = raw[key]
        tables.append(dict(cohort=cohort, method=name, attempted=len(y), **met))
        for i, r in enumerate(rows):
            details.append(
                {
                    "cohort": cohort,
                    "method": name,
                    "id": r["id"],
                    "group": r["group"],
                    "label": r["label"],
                    "score": s[i],
                    "threshold": threshold[i],
                    "prediction": dec[i],
                    "stratum": stratum(r["features"]["dom"][0])
                    if r["features"]["dom"][0] is not None
                    else "missing",
                }
            )
    return tables, details


def v2_method(bundle, rows, policy):
    b = dict(bundle, selected=policy)
    preds = previous_predict(b, rows)
    return (
        np.array([np.nan if r["score"] is None else r["score"] for r in preds]),
        np.array([r["threshold"] for r in preds]),
    )


def sparse_thresholds(rows, values, global_threshold):
    # The deployment stream may contain either class at every complexity level.
    # Fit stratum cutoffs only on naturally URL+DOM training examples, using
    # equal class costs and a pooled pseudo-sample to stabilize small strata.
    valid = np.array(
        [
            all(any(v is not None for v in r["features"][m]) for m in ("url", "dom"))
            and not any(
                v is not None for m in ("http", "visual") for v in r["features"][m]
            )
            for r in rows
        ]
    )
    labels = np.array([r["label"] for r in rows])
    strata = np.array(
        [
            stratum(r["features"]["dom"][0])
            if r["features"]["dom"][0] is not None
            else "missing"
            for r in rows
        ]
    )
    valid &= np.isfinite(values)
    cuts = {}
    for level in ("simple", "middle", "complex"):
        match = valid & (strata == level)
        if min(np.sum(match & (labels == y)) for y in (0, 1)) < 8:
            cuts[level] = global_threshold
            continue
        grid = []
        for t in np.linspace(0.30, 0.80, 21):
            # Add six pseudo-observations per class from the whole training pool.
            decisions = values >= t
            rates = []
            for y in (0, 1):
                local = match & (labels == y)
                pooled = valid & (labels == y)
                correct = decisions == (y == 1)
                rates.append(
                    (correct[local].sum() + 6 * correct[pooled].mean())
                    / (local.sum() + 6)
                )
            grid.append(
                (sum(rates) / 2, min(rates), -abs(t - global_threshold), float(t))
            )
        cuts[level] = max(grid)[-1]
    return cuts


def routed_scores(rows, raw, hs, candidate, cutoff, cuts, anchor, anchor_cut, blend):
    # The established archive model and broad-domain URL+DOM model are routed
    # exclusively by observed modalities. Neither source nor label is an input.
    anchor = np.asarray(anchor)
    c = np.broadcast_to(anchor_cut, anchor.shape).copy().astype(float)
    scores = anchor.copy()
    paired = raw.dom.notna() & (raw.visual.notna() | np.isfinite(hs))
    aux = average([raw.url, raw.visual, hs], [2, 1, 2])
    if blend:
        use = paired & np.isfinite(aux) & np.isfinite(anchor)
        scores[use] = 0.8 * anchor[use] + 0.2 * aux[use]
        c[use] = 0.8 * c[use] + 0.2 * 0.5
    dual = raw.url.notna() & raw.dom.notna() & raw.visual.isna() & ~np.isfinite(hs)
    scores[dual] = candidate[dual]
    for i in np.flatnonzero(dual):
        n = rows[i]["features"]["dom"][0]
        c[i] = cuts.get(stratum(n), cutoff) if n is not None else cutoff
    return scores, c


def train_candidates(train_rows):
    y = np.array([r["label"] for r in train_rows])
    groups = np.array([r["group"] for r in train_rows])
    oof = pd.DataFrame(np.nan, index=range(len(y)), columns=SPECS)
    foldlog = []
    for fold, (tr, va) in enumerate(
        StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(y, y, groups)
    ):
        assert not set(groups[tr]) & set(groups[va])
        heads = fit_heads([train_rows[i] for i in tr])
        oof.iloc[va] = capture_scores(heads, [train_rows[i] for i in va]).to_numpy()
        foldlog.extend(
            {"id": train_rows[i]["id"], "group": groups[i], "fold": fold} for i in va
        )
    http = http_scores(oof)
    # Preserve the established 0.5 cutoff for the HTTP ablation.
    http_name, _ = rank(y, http, (0.5,))
    policy, t = rank(
        y,
        {k: v for k, v in candidates(oof, http[http_name]).items() if k != "dom_first"},
    )
    _, dom_t = rank(y, {"dom_first": candidates(oof, http[http_name])["dom_first"]})
    heads = fit_heads(train_rows)
    cut_meta = sparse_thresholds(
        train_rows, candidates(oof, http[http_name])[policy], t
    )
    cut_dom = sparse_thresholds(train_rows, oof.dom.to_numpy(), dom_t)
    return heads, http_name, policy, t, dom_t, foldlog, cut_meta, cut_dom


def train(old, supplement, output):
    if output.exists():
        raise FileExistsError(output)
    orig = read_rows(old / "cohort/development.jsonl")
    extra = read_rows(supplement)
    rows = orig + extra
    validate(rows)
    train_rows = [r for r in rows if r["partition"] == "train"]
    if {r["group"] for r in train_rows} & {
        r["group"] for r in rows if r["partition"] == "validation"
    }:
        raise ValueError("group leakage")
    heads, http_name, policy, t, dom_t, foldlog, cut_meta, cut_dom = train_candidates(
        train_rows
    )
    oldbundle = joblib.load(old / "final_model/models/bundle.joblib")
    bundle = {
        "heads": heads,
        "http": http_name,
        "fusion": policy,
        "threshold": t,
        "dom_threshold": dom_t,
        "previous": oldbundle,
        "sparse_cuts": cut_meta,
        "sparse_dom_cuts": cut_dom,
    }
    output.mkdir()
    write_json(
        output / "training_choice.json",
        {
            "http": http_name,
            "fusion": policy,
            "threshold": t,
            "dom_threshold": dom_t,
            "seed": SEED,
        },
    )
    tables = []
    details = []
    for label, rs in [
        ("original_validation", [r for r in orig if r["partition"] == "validation"]),
        (
            "new_stratified_validation",
            [r for r in extra if r["partition"] == "validation"],
        ),
    ]:
        raw = capture_scores(heads, rs)
        hs = http_scores(raw)
        methods = (
            {k: (s, 0.5) for k, s in hs.items()}
            if label == "original_validation"
            else {}
        )
        methods.update(
            {
                k: (raw[k].to_numpy(), 0.5)
                for k in ["url", "visual"]
                if np.isfinite(raw[k]).any()
            }
        )
        methods["refit_dom_only"] = (raw.dom.to_numpy(), dom_t)
        fs = candidates(raw, hs[http_name])
        methods.update(
            previous_dom=v2_method(oldbundle, rs, "dom"),
            previous_stack=v2_method(oldbundle, rs, "stacked_fusion"),
            refit_dom=(fs["dom_first"], dom_t),
            candidate_fusion=(fs[policy], t),
        )
        anchor, ac = methods["previous_dom"]
        methods["routed_dom"] = routed_scores(
            rs, raw, hs[http_name], fs["dom_first"], dom_t, cut_dom, anchor, ac, False
        )
        methods["routed_fusion_by_complexity"] = routed_scores(
            rs, raw, hs[http_name], fs[policy], t, cut_meta, anchor, ac, True
        )
        methods["routed_fusion"] = routed_scores(
            rs, raw, hs[http_name], fs[policy], t, {}, anchor, ac, True
        )
        a, b = cohort_table(rs, methods, label)
        tables += a
        details += b
        if label == "original_validation":
            ix = np.isfinite(raw[["dom", "url", "visual", "http_old"]].to_numpy()).all(
                axis=1
            )
            subset = [r for r, keep in zip(rs, ix) if keep]
            paired = {
                k: (v[ix], np.broadcast_to(c, len(ix))[ix])
                for k, (v, c) in methods.items()
            }
            a, b = cohort_table(subset, paired, "complete_original")
            tables += a
            details += b
    table = pd.DataFrame(tables)
    mat = table.pivot(index="method", columns="cohort", values="f1")
    # A default must not lose on either development cohort against either DOM-first comparator.
    best_dom = mat.loc[["previous_dom", "refit_dom", "routed_dom"]].max(axis=0)
    fusion_ok = (mat.loc["candidate_fusion"] >= best_dom - 1e-12).all() and (
        mat.loc["candidate_fusion"] > best_dom + 1e-12
    ).any()
    routed_ok = (mat.loc["routed_fusion"] >= best_dom - 1e-12).all() and (
        mat.loc["routed_fusion"] > best_dom + 1e-12
    ).any()
    dom_ok = (mat.loc["routed_dom"] >= mat.loc["previous_dom"] - 1e-12).all()
    default = (
        "routed_fusion"
        if routed_ok
        else "candidate_fusion"
        if fusion_ok
        else "routed_dom"
        if dom_ok
        else "previous_dom"
    )
    htable = table[
        table.method.isin(HTTP_NAMES) & table.cohort.eq("original_validation")
    ].set_index("method")
    good = all(
        htable.loc[http_name, m] >= htable.loc["http_old", m]
        for m in ["precision", "recall", "f1"]
    )
    bundle["standalone_http"] = http_name if good else "http_old"
    bundle["default"] = default
    joblib.dump(bundle, output / "bundle.joblib", compress=3)
    table.to_csv(output / "comparison.csv", index=False)
    pd.DataFrame(details).to_csv(output / "predictions.csv", index=False)
    sf = pd.DataFrame(details).query("prediction == prediction").copy()
    sf["error"] = sf.label.ne(sf.prediction)
    summary = sf.groupby(["cohort", "method", "stratum", "label"]).agg(
        rows=("id", "size"), errors=("error", "sum")
    )
    summary.to_csv(output / "subgroups.csv")
    pd.DataFrame(foldlog).to_csv(output / "folds.csv", index=False)
    write_json(
        output / "decision.json",
        {
            "default": default,
            "http_standalone": bundle["standalone_http"],
            "fusion_http": http_name,
            "fusion": policy,
            "fusion_threshold": t,
            "development_selection": True,
            "test_evaluations": 0,
            "train_original": len([r for r in orig if r["partition"] == "train"]),
            "train_supplement": len([r for r in extra if r["partition"] == "train"]),
            "bundle_sha256": hashlib.sha256(
                (output / "bundle.joblib").read_bytes()
            ).hexdigest(),
        },
    )


def infer(bundle, rows, policy=None):
    validate(rows)
    policy = policy or bundle["default"]
    if "first_candidate" in bundle:
        if policy == "http" and bundle.get("native_http"):
            return score(bundle["native_heads"][bundle["native_http"]], rows), 0.5
        if policy in ("corrected_fusion", "corrected_dom"):
            from .corrective import apply

            return apply(bundle, rows, policy)
        return infer(bundle["first_candidate"], rows, policy)
    if policy == "previous_dom":
        return v2_method(bundle["previous"], rows, "dom")
    raw = capture_scores(bundle["heads"], rows)
    hs = http_scores(raw)
    fs = candidates(raw, hs[bundle["http"]])
    if policy in ("routed_dom", "routed_fusion", "routed_fusion_by_complexity"):
        use_blend = policy != "routed_dom"
        anchor, ac = v2_method(bundle["previous"], rows, "dom")
        key = bundle["fusion"] if use_blend else "dom_first"
        t = bundle["threshold"] if use_blend else bundle["dom_threshold"]
        cuts = bundle["sparse_cuts" if use_blend else "sparse_dom_cuts"]
        if policy == "routed_fusion":
            cuts = {}
        return routed_scores(
            rows, raw, hs[bundle["http"]], fs[key], t, cuts, anchor, ac, use_blend
        )
    if policy == "http":
        return hs[bundle["standalone_http"]], 0.5
    if policy == "candidate_fusion":
        return fs[bundle["fusion"]], bundle["threshold"]
    if policy == "refit_dom":
        return fs["dom_first"], bundle["dom_threshold"]
    raise ValueError("unknown policy")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for arg in ["old", "supplement", "output"]:
        p.add_argument("--" + arg, type=Path, required=True)
    train(**vars(p.parse_args()))
