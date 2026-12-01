"""After freezing, match fresh Phish360 domains on protocol, path, password and link volume before scoring."""

import json, csv
from collections import defaultdict, Counter
import numpy as np, joblib
from scipy.optimize import linear_sum_assignment
from scipy.spatial.distance import cdist
from subjects import R, P, B, key, read, rank_keys, ranked
from cohort import Seen, raw, unique
from learner import score
from train_replay import report_csv, metric


def block(r):
    d = r["dom"]
    links = round(np.expm1(d[11]) + np.expm1(d[12]))
    return (
        int(d[9]),
        min(2, round(np.expm1(d[22]))),
        int(d[0]),
        0 if links < 5 else 1 if links < 25 else 2,
    )


def main():
    root = R / "release"
    known = Seen()
    known.load_prior()
    for r in read(P / "cohort.jsonl") + read(P / "native.jsonl"):
        known.add(r)
    for m in ("fit", "confirm", "fresh", "fresh2", "fresh3", "fresh4"):
        for r in raw(m):
            known.add(r)
    for name in ("design", "confirmation_design", "ranked_stress_design"):
        for r in read(B / "data" / (name + ".jsonl")):
            known.domains.add(r["domain"])
    bank = rank_keys()
    rows = unique(
        [r for r in read(P / "public_dom.jsonl") if not ranked(r["domain"], bank)],
        known,
    )
    strata = defaultdict(lambda: [[], []])
    for r in sorted(rows, key=lambda x: key("hardcheck-r2/" + x["id"])):
        strata[block(r)][r["y"]].append(r)
    pairs = []
    samples = []
    for stratum, (a, b) in sorted(strata.items()):
        if not a or not b:
            continue
        # Among exact matches, minimize discrepancy in on- and off-site link counts.
        cost = cdist([x["dom"][11:13] for x in a], [x["dom"][11:13] for x in b])
        ai, bi = linear_sum_assignment(cost)
        for i, j in zip(ai, bi):
            n, p = a[i], b[j]
            idx = len(pairs) + 1
            pairs.append(
                dict(
                    pair=idx,
                    normal=n["id"],
                    phish=p["id"],
                    https=stratum[0],
                    path_depth_capped_two=stratum[1],
                    password=stratum[2],
                    link_volume_bucket=stratum[3],
                    distance=float(cost[i, j]),
                )
            )
            for r in (n, p):
                samples.append(
                    dict(
                        id=r["id"],
                        pair=idx,
                        group=key(r["domain"]),
                        dom=r["dom"],
                        y=r["y"],
                        history=[0.0] * 7,
                    )
                )
    assert len({x["group"] for x in samples}) == len(samples)
    report_csv(root / "results/hard_control_pairs.csv", pairs)
    (root / "data/hard_control_design.jsonl").write_text(
        "".join(json.dumps(s) + "\n" for s in samples)
    )
    # Model is already frozen. Geometry, image filenames and current label are never model inputs.
    model = joblib.load(root / "model/unseen.joblib")
    out = [
        dict(
            id=r["id"],
            group=r["group"],
            pair=r["pair"],
            y=r["y"],
            score=score(model, r)["selected"],
        )
        for r in samples
    ]
    report_csv(root / "results/hard_control_predictions.csv", out)
    report_csv(root / "results/hard_control_metrics.csv", [metric(out, "score")])
    print("pairs", len(pairs), "results", metric(out, "score"), flush=True)


if __name__ == "__main__":
    main()
