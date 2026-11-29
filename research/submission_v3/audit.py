"""Paired development diagnostics for replay, disjoint capture challenges and routing."""

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.model_selection import StratifiedGroupKFold

from research.full_model_v2.model import MODS, SEED, fit, score, usable, validate

from .challenge import digest, stratum
from .pipeline import (
    candidates,
    capture_scores,
    cohort_table,
    http_scores,
    infer,
    rank,
    read_rows,
    routed_scores,
    train_candidates,
    v2_method,
    write_json,
)


def export(out, rows, methods, cohort, dom="routed_dom", fused="routed_fusion"):
    metrics, details = cohort_table(rows, methods, cohort)
    df = pd.DataFrame(details)
    df.to_csv(out / "predictions.csv", index=False)
    pd.DataFrame(metrics).to_csv(out / "metrics.csv", index=False)
    df = df.dropna(subset=["prediction"]).copy()
    df["error"] = df.label.ne(df.prediction)
    df.groupby(["method", "stratum", "label"]).agg(
        rows=("id", "size"), errors=("error", "sum")
    ).to_csv(out / "subgroups.csv")
    matched(df, dom, fused).to_csv(out / "paired_errors.csv", index=False)


def matched(df, dom, fused):
    rows = []
    for cohort, part in df.groupby("cohort"):
        for ref in (dom, "previous_dom", "refit_dom", "previous_stack"):
            if ref not in set(part.method):
                continue
            p = (
                part[part.method.eq(ref)]
                .merge(
                    part[part.method.eq(fused)],
                    on=["id", "label"],
                    validate="one_to_one",
                )
                .dropna(subset=["prediction_x", "prediction_y"])
            )
            a = p.label != p.prediction_x
            b = p.label != p.prediction_y
            corrected = int(sum(a & ~b))
            added = int(sum(~a & b))
            both = int(sum(a & b))
            n = corrected + added
            rows.append(
                {
                    "cohort": cohort,
                    "reference": ref,
                    "fusion": fused,
                    "n": len(p),
                    "corrected": corrected,
                    "introduced": added,
                    "both_wrong": both,
                    "net_errors_removed": corrected - added,
                    "mcnemar_exact_p": binomtest(corrected, n, 0.5).pvalue if n else 1,
                }
            )
    return pd.DataFrame(rows).drop_duplicates()


def retrospective(old, supplement, output):
    original = [
        r
        for r in read_rows(old / "cohort/development.jsonl")
        if r["partition"] == "train"
    ]
    extra = [r for r in read_rows(supplement) if r["partition"] == "train"]
    validate(original + extra)
    eligible = [r for r, use in zip(original, usable(original, MODS)) if use]

    def level(r):
        return stratum(r["features"]["dom"][0])

    hard = [
        r for r in eligible if (r["label"], level(r)) in ((0, "simple"), (1, "complex"))
    ]
    groups = {r["group"] for r in hard}
    held = hard.copy()
    for y in (0, 1):
        controls = sorted(
            (r for r in eligible if r["label"] == y and level(r) == "middle"),
            key=lambda r: digest("paired-controls-v3:" + r["id"]),
        )
        picked = 0
        for r in controls:
            if r["group"] not in groups:
                held.append(r)
                groups.add(r["group"])
                picked += 1
            if picked == 8:
                break
    archive_train = [r for r in original if r["group"] not in groups]
    train = archive_train + extra
    if {r["group"] for r in train} & groups:
        raise ValueError("overlap")
    heads, h, policy, t, dt, _, _cuts, dcuts = train_candidates(train)
    tr_y = np.array([r["label"] for r in archive_train])
    tr_groups = np.array([r["group"] for r in archive_train])
    anchor_oof = np.full(len(tr_y), np.nan)

    def old_dom(rs):
        return fit(rs, ("dom",), "random_forest", True)

    for tr, va in StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(
        tr_y, tr_y, tr_groups
    ):
        anchor_oof[va] = score(
            old_dom([archive_train[i] for i in tr]), [archive_train[i] for i in va]
        )
    _, ac = rank(tr_y, {"anchor": anchor_oof}, (0.4, 0.45, 0.5, 0.55, 0.6, 0.65))
    anchor = score(old_dom(archive_train), held)
    raw = capture_scores(heads, held)
    hs = http_scores(raw)
    fs = candidates(raw, hs[h])
    methods = {k: (v, 0.5) for k, v in hs.items()}
    methods.update(
        refit_dom=(fs["dom_first"], dt),
        routed_dom=routed_scores(
            held, raw, hs[h], fs["dom_first"], dt, dcuts, anchor, ac, False
        ),
        routed_fusion=routed_scores(
            held, raw, hs[h], fs[policy], t, {}, anchor, ac, True
        ),
    )
    output.mkdir()
    export(output, held, methods, "retrospective_group_holdback")
    write_json(
        output / "receipt.json",
        {
            "complete_hard": len(hard),
            "complete_controls": len(held) - len(hard),
            "held_groups": len(groups),
            "archive_train": len(archive_train),
            "supplement_train": len(extra),
            "all_archive_rows_withheld": len(original) - len(archive_train),
            "train_group_overlap": 0,
            "purpose": "post-hoc refit diagnostic; separate fitted models; not independent test",
        },
    )


def archive(records, release, output):
    rs = read_rows(records)
    validate(rs)
    if not rs or not all(r["partition"] == "validation" for r in rs):
        raise ValueError("separate validation rows required")
    bundle = joblib.load(release / "bundle.joblib")
    raw = capture_scores(bundle["heads"], rs)
    methods = {k: (v, 0.5) for k, v in http_scores(raw).items()}
    methods["previous_dom"] = v2_method(bundle["previous"], rs, "dom")
    methods["previous_stack"] = v2_method(bundle["previous"], rs, "stacked_fusion")
    methods.update(
        {
            k: infer(bundle, rs, k)
            for k in ("routed_dom", "refit_dom", "routed_fusion", "candidate_fusion")
        }
    )
    output.mkdir()
    export(output, rs, methods, "new_native_four_modality")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="command", required=True)
    for cmd, names in [
        ("retrospective", ("old", "supplement", "output")),
        ("archive", ("records", "release", "output")),
    ]:
        cmd_parser = sub.add_parser(cmd)
        for k in names:
            cmd_parser.add_argument("--" + k, type=Path, required=True)
    a = vars(p.parse_args())
    cmd = a.pop("command")
    (retrospective if cmd == "retrospective" else archive)(**a)
