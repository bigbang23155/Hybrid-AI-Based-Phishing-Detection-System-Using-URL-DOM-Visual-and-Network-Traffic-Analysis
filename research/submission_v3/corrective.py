"""Complexity-balanced training after the first native development challenge."""

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from research.full_model_v1.core import make_model
from research.full_model_v2.model import MODS, SEED, matrix, score, usable, validate

from .challenge import stratum
from .pipeline import cohort_table, infer, read_rows, write_json
from .release import read_bundle, sha

SPECS = {
    "dom": (("dom",), "random_forest", False),
    "url": (("url",), "random_forest", False),
    "visual": (("visual",), "extra_trees", False),
    "http20": (("http",), "logistic_regression", True),
    "http42": (("http",), "logistic_regression", False),
    "http_tree": (("http",), "extra_trees", False),
    "joint_rf": (MODS, "random_forest", False),
    "joint_gbdt": (MODS, "hist_gradient_boosting", False),
}


def levels(rows):
    return np.array([stratum(r["features"]["dom"][0]) for r in rows])


def weights(y, level):
    # A blend of empirical sampling and equal mass per observed class/complexity cell.
    keys = [(int(v), str(w)) for v, w in zip(y, level)]
    cells = pd.Series(keys).value_counts().to_dict()
    return np.array([0.25 + 0.75 * len(keys) / (len(cells) * cells[k]) for k in keys])


def fit_heads(rows):
    y = np.array([r["label"] for r in rows])
    w = weights(y, levels(rows))
    out = {}
    for key, (mods, family, base) in SPECS.items():
        x = matrix(rows, mods, base)
        keep = np.isfinite(x).any(axis=0)
        est = make_model(family)
        est.fit(x[:, keep], y, **{est.steps[-1][0] + "__sample_weight": w})
        out[key] = {
            "model": est,
            "columns": keep,
            "mods": mods,
            "family": family,
            "baseline": base,
            "fit_rows": len(rows),
            "train_groups": sorted({r["group"] for r in rows}),
        }
    return out


def raw_scores(heads, rows):
    return {k: score(e, rows) for k, e in heads.items()}


def recipes(raw):
    h = 0.5 * raw["http20"] + 0.25 * raw["http42"] + 0.25 * raw["http_tree"]
    aux = 0.5 * raw["url"] + 0.5 * raw["visual"]
    independent = {}
    for hw in [0.25, 0.5, 0.75]:
        for d in [0.15, 0.4]:
            remainder = 1 - hw
            independent[f"late_http{hw}_dom{d}"] = hw * h + remainder * (
                d * raw["dom"] + (1 - d) * aux
            )
    joint = 0.5 * raw["joint_rf"] + 0.5 * raw["joint_gbdt"]
    return {
        **independent,
        "joint_rf": raw["joint_rf"],
        "joint_gbdt": raw["joint_gbdt"],
        "joint_mean": joint,
        "joint_http": 0.5 * joint + 0.5 * h,
        "joint_late": 0.5 * joint + 0.5 * independent["late_http0.5_dom0.4"],
    }


def select(y, lev, candidates):
    records = []
    w = weights(y, lev)
    for name, s in candidates.items():
        for t in [0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65]:
            pred = s >= t
            cell_rates = [
                (pred[(y == c) & (lev == l)] == c).mean()
                for c in (0, 1)
                for l in ("simple", "middle", "complex")
                if ((y == c) & (lev == l)).any()
            ]
            acc = float(np.mean(pred == y))
            balanced = float(np.mean(cell_rates))
            objective = 0.65 * balanced + 0.25 * acc + 0.1 * min(cell_rates)
            records.append(
                {
                    "method": name,
                    "threshold": t,
                    "objective": objective,
                    "mean_cell_accuracy": balanced,
                    "accuracy": acc,
                    "worst_cell": min(cell_rates),
                    "brier": float(np.average((s - y) ** 2, weights=w)),
                }
            )
    winner = max(
        records,
        key=lambda r: (
            r["objective"],
            -r["brier"],
            -abs(r["threshold"] - 0.5),
            r["method"],
        ),
    )
    return (winner["method"], winner["threshold"]), records


def apply(bundle, rows, policy):
    base, c = infer(
        bundle["first_candidate"],
        rows,
        "routed_fusion" if policy == "corrected_fusion" else "routed_dom",
    )
    base = base.copy()
    cuts = np.broadcast_to(c, len(rows)).copy()
    full = usable(rows, MODS)
    if full.any():
        native = [r for r, k in zip(rows, full) if k]
        raw = raw_scores(bundle["native_heads"], native)
        if policy == "corrected_dom":
            name, t = bundle["native_dom"]
            s = raw[name]
        else:
            name, t = bundle["native_fusion"]
            s = recipes(raw)[name]
        base[full] = s
        cuts[full] = t
    return base, cuts


def train(old, supplement, first, archive, output):
    # Archive wave 1 was scored with the earlier freeze, then explicitly moved into corrective training.
    origin = read_rows(old / "cohort/development.jsonl")
    native = [r for r in origin if r["partition"] == "train" and usable([r], MODS)[0]]
    feedback = read_rows(archive)
    validate(origin + feedback)
    if not all(
        r["partition"] == "validation" and usable([r], MODS)[0] for r in feedback
    ):
        raise ValueError("unexpected feedback cohort")
    spec, previous = read_bundle(first)
    if {r["group"] for r in feedback} & set(spec["development_groups"]) or {
        r["group"] for r in feedback
    } & set(spec["expected_test_groups"].values()):
        raise ValueError("group overlap")
    native += feedback
    y = np.array([r["label"] for r in native])
    lev = levels(native)
    groups = np.array([r["group"] for r in native])
    oof = {k: np.full(len(native), np.nan) for k in SPECS}
    ledger = []
    for fold, (tr, va) in enumerate(
        StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(y, y, groups)
    ):
        if set(groups[tr]) & set(groups[va]):
            raise ValueError("fold overlap")
        hs = fit_heads([native[i] for i in tr])
        ps = raw_scores(hs, [native[i] for i in va])
        for k, v in ps.items():
            oof[k][va] = v
        ledger.extend(
            {"id": native[i]["id"], "group": groups[i], "fold": fold} for i in va
        )
    if not all(np.isfinite(v).all() for v in oof.values()):
        raise ValueError("incomplete OOF")
    candidate, selection = select(y, lev, recipes(oof))
    dom, dom_selection = select(y, lev, {"dom": oof["dom"]})
    output.mkdir()
    # Both reference policies and their thresholds are frozen before wave 2 scoring.
    bundle = {
        "first_candidate": previous,
        "previous": previous["previous"],
        "heads": previous["heads"],
        "standalone_http": previous["standalone_http"],
        "http": previous["http"],
        "default": "corrected_fusion",
        "native_heads": fit_heads(native),
        "native_fusion": candidate,
        "native_dom": dom,
    }
    validation = [r for r in origin if r["partition"] == "validation"]
    baseline = infer(previous, validation, "http")
    update = score(bundle["native_heads"]["http20"], validation)
    table, _ = cohort_table(
        validation, {"old": baseline, "updated": (update, 0.5)}, "http_guard"
    )
    before, after = table
    bundle["native_http"] = (
        "http20"
        if after["n"] == before["n"]
        and all(after[k] >= before[k] for k in ("precision", "recall", "f1"))
        else None
    )
    joblib.dump(bundle, output / "bundle.joblib", compress=3)
    freeze = dict(
        spec,
        version="3.1",
        policy=bundle["default"],
        model_sha256=sha(output / "bundle.joblib"),
        development_ids=sorted(
            set(spec["development_ids"]) | {r["id"] for r in feedback}
        ),
        development_groups=sorted(
            set(spec["development_groups"]) | {r["group"] for r in feedback}
        ),
        feedback_sha256=sha(archive),
        previous_model_sha256=spec["model_sha256"],
    )
    write_json(output / "freeze.json", freeze)
    write_json(
        output / "decision.json",
        {
            "default": bundle["default"],
            "native_fusion": candidate,
            "native_dom": dom,
            "standalone_http": bundle["native_http"] or "previous_http",
            "complete_fit_rows": len(native),
            "wave1_feedback": len(feedback),
            "wave2_training_rows": 0,
            "test_evaluations": 0,
            "bundle_sha256": freeze["model_sha256"],
        },
    )
    pd.DataFrame(ledger).to_csv(output / "native_folds.csv", index=False)
    pd.DataFrame(selection + dom_selection).to_csv(
        output / "training_selection.csv", index=False
    )
    tables = []
    details = []
    for lab, rs in [
        ("original_validation", [r for r in origin if r["partition"] == "validation"]),
        (
            "new_stratified_validation",
            [r for r in read_rows(supplement) if r["partition"] == "validation"],
        ),
    ]:
        a, b = compare(bundle, rs, lab)
        tables += a
        details += b
    pd.DataFrame(tables).to_csv(output / "comparison.csv", index=False)
    pd.DataFrame(details).to_csv(output / "predictions.csv", index=False)


def comparison_methods(bundle, rs):
    prev = bundle["first_candidate"]
    methods = {k: apply(bundle, rs, k) for k in ("corrected_fusion", "corrected_dom")}
    methods["previous_http"] = infer(prev, rs, "http")
    methods["http"] = infer(bundle, rs, "http")
    for k in ("routed_fusion", "routed_dom", "refit_dom", "previous_dom"):
        methods[k] = infer(prev, rs, k)
    raw = raw_scores(bundle["native_heads"], rs)
    for k in ("dom", "url", "visual", "http20", "http42", "http_tree"):
        if np.isfinite(raw[k]).any():
            methods["rebalanced_" + k] = (
                raw[k],
                bundle["native_dom"][1] if k == "dom" else 0.5,
            )
    return methods


def compare(bundle, rs, lab):
    return cohort_table(rs, comparison_methods(bundle, rs), lab)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("old", "supplement", "first", "archive", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    train(**vars(p.parse_args()))
