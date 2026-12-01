"""Outcome-blind one-to-one visual matching of held-out different-domain login pages."""

import csv, json, sys
from pathlib import Path
import numpy as np
from scipy.spatial.distance import cdist
from scipy.optimize import linear_sum_assignment
from train_replay import metric, report_csv


def main(root):
    design = [json.loads(l) for l in (root / "data/design.jsonl").open()]
    features = [r for r in design if r["panel"] == "paired_fit"]
    fit = np.array([r["visual"] for r in features])
    sd = np.maximum(fit.std(0), 0.035)

    def v(r):
        return np.array(r["visual"]) / sd

    pool = [r for r in design if r["panel"] == "new"]
    chosen = []
    for password in (0, 1):
        a = sorted(
            [r for r in pool if r["y"] == 0 and r["dom"][0] == password],
            key=lambda x: x["id"],
        )
        b = sorted(
            [r for r in pool if r["y"] == 1 and r["dom"][0] == password],
            key=lambda x: x["id"],
        )
        if not a or not b:
            continue
        distance = cdist(
            [v(r) for r in a], [v(r) for r in b], metric="euclidean"
        ) / np.sqrt(len(sd))
        ia, ib = linear_sum_assignment(distance)
        for i, j in zip(ia, ib):
            chosen.append(
                dict(
                    normal=a[i]["id"],
                    phish=b[j]["id"],
                    both_password=password,
                    visual_rms=float(distance[i, j]),
                )
            )
    report_csv(root / "results/matched_pairs.csv", chosen)
    ids = {p[k] for p in chosen for k in ("normal", "phish")}
    rows = [
        r
        for r in csv.DictReader(
            (root / "results/predictions.csv").open(encoding="utf-8-sig")
        )
        if r["panel"] == "new" and r["id"] in ids
    ]
    for r in rows:
        r["y"] = int(r["y"])
        for k in (
            "previous_visual",
            "global_only",
            "two_views",
            "static",
            "hybrid_no_history",
            "history_challenger",
            "selected",
        ):
            r[k] = float(r[k])
    report_csv(
        root / "results/matched_metrics.csv",
        [
            dict(model=k, **metric(rows, k))
            for k in (
                "previous_visual",
                "global_only",
                "two_views",
                "static",
                "hybrid_no_history",
                "history_challenger",
                "selected",
            )
        ],
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
