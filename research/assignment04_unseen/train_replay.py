"""Train solely on the two fit partitions. Write and hash model before scoring evaluation rows."""

import json, csv, argparse, hashlib
from pathlib import Path
from collections import defaultdict, Counter
import joblib, numpy as np
from learner import learn, score
from sklearn.metrics import f1_score, balanced_accuracy_score, precision_score
from scipy.stats import binomtest


def report_csv(p, rows):
    with p.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=list(dict.fromkeys(k for r in rows for k in r))
        )
        w.writeheader()
        w.writerows(rows)


def wilson(numerator, total):
    if not total:
        return (None, None)
    p = numerator / total
    z = 1.959963984540054
    q = 1 + z * z / total
    center = (p + z * z / (2 * total)) / q
    radius = z * np.sqrt(p * (1 - p) / total + z * z / (4 * total**2)) / q
    return max(0.0, center - radius), min(1.0, center + radius)


def metric(rows, k):
    a = [r for r in rows if r.get(k) is not None]
    y = np.array([r["y"] for r in a])
    pred = np.array([r[k] >= 0.5 for r in a])
    tn = int(np.sum((y == 0) & ~pred))
    tp = int(np.sum((y == 1) & pred))
    fp = int(np.sum((y == 0) & pred))
    fn = int(np.sum((y == 1) & ~pred))
    return dict(
        FPR_lower95=wilson(fp, tn + fp)[0],
        FPR_upper95=wilson(fp, tn + fp)[1],
        recall_lower95=wilson(tp, tp + fn)[0],
        recall_upper95=wilson(tp, tp + fn)[1],
        n=len(a),
        normal=tn + fp,
        phish=tp + fn,
        FP=fp,
        FN=fn,
        TP=tp,
        TN=tn,
        phishing_precision=tp / (tp + fp) if tp + fp else None,
        phishing_recall=tp / (tp + fn) if tp + fn else None,
        FPR=fp / (tn + fp) if tn + fp else None,
        F1=2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    )


def main(root):
    rows = [json.loads(l) for l in (root / "data/design.jsonl").open()]
    train = [r for r in rows if r["panel"].endswith("_fit")]
    evaluate = [
        r
        for r in rows
        if r["panel"] in ("old63", "new", "public_holdout", "http_replay")
    ]
    train_domains = {r["group"] for r in train}
    assert len(train_domains) == len(train)
    assert not train_domains.intersection(r["group"] for r in evaluate)
    ex = [r["group"] for r in evaluate if r["panel"] != "http_replay"]
    assert len(set(ex)) == len(ex)
    results = root / "results"
    results.mkdir(exist_ok=True)
    models = root / "model"
    models.mkdir(exist_ok=True)
    bundle, receipt = learn(train)
    dst = models / "unseen.joblib"
    joblib.dump(bundle, dst, compress=3)
    receipt["model_sha256"] = hashlib.sha256(dst.read_bytes()).hexdigest()
    receipt["training_manifest_sha256"] = hashlib.sha256(
        "\n".join(sorted(r["id"] for r in train)).encode()
    ).hexdigest()
    receipt["train_by_panel"] = {
        p: dict(Counter(r["y"] for r in train if r["panel"] == p))
        for p in sorted({r["panel"] for r in train})
    }
    (results / "model_freeze.json").write_text(json.dumps(receipt, indent=2))
    mdl = joblib.load(dst)
    baseline = joblib.load(models / "legacy_visual.joblib")
    records = []
    for r in evaluate:
        out = {
            k: r.get(k)
            for k in (
                "id",
                "group",
                "panel",
                "source",
                "y",
                "history_state",
                "historical_crawls",
                "prior_html",
            )
        }
        if r["panel"] == "http_replay":
            out["frozen_four"] = (r["full"] + 1) / 2
            out["http_score"] = r["http"]
            out["eligible"] = not r["ranked"] and r["login"]
            # Fixed development routing: static+HTTP anchor retained, equal weight for the login specialist.
            out["integrated_four"] = (
                0.5 * out["frozen_four"] + 0.5 * score(mdl, r)["selected"]
                if out["eligible"]
                else out["frozen_four"]
            )
        else:
            out.update(score(mdl, r))
            if r.get("global_pixels"):
                prob = baseline.predict_proba([r["global_pixels"]])[0, 1]
                margin = (prob - 0.4) / (0.6 if prob >= 0.4 else 0.4)
                out["previous_visual"] = (margin + 1) / 2
            if "old_hybrid_margin" in r:
                out["previous_hybrid"] = (r["old_hybrid_margin"] + 1) / 2
                if "old_visual_margin" in r:
                    assert (
                        abs((r["old_visual_margin"] + 1) / 2 - out["previous_visual"])
                        < 1e-9
                    )
        records.append(out)
    report_csv(results / "predictions.csv", records)
    metrics = []
    paired = []
    for panel in ["old63", "new", "public_holdout", "http_replay"]:
        pool = [r for r in records if r["panel"] == panel]
        for subset, slice_ in (
            [("all", pool)]
            + [
                (s, [r for r in pool if r["history_state"] == s])
                for s in ("record", "no_root_hit", "incomplete", "parent_only")
            ]
            + [
                ("prior_html", [r for r in pool if r["prior_html"]]),
                ("eligible", [r for r in pool if r.get("eligible")]),
            ]
        ):
            for k in (
                "previous_visual",
                "previous_hybrid",
                "global_only",
                "two_views",
                "static",
                "hybrid_no_history",
                "history_challenger",
                "selected",
                "frozen_four",
                "integrated_four",
            ):
                if any(k in r for r in slice_):
                    metrics.append(
                        dict(panel=panel, subset=subset, model=k, **metric(slice_, k))
                    )
        for x, z in [
            ("previous_visual", "selected"),
            ("previous_hybrid", "selected"),
            ("global_only", "two_views"),
            ("static", "selected"),
            ("hybrid_no_history", "history_challenger"),
            ("frozen_four", "integrated_four"),
        ]:
            sel = [r for r in pool if x in r and z in r]
            if not sel:
                continue
            a = sum((r[x] >= 0.5) != r["y"] and (r[z] >= 0.5) == r["y"] for r in sel)
            b = sum((r[x] >= 0.5) == r["y"] and (r[z] >= 0.5) != r["y"] for r in sel)
            paired.append(
                dict(
                    panel=panel,
                    before=x,
                    after=z,
                    n=len(sel),
                    fixed=a,
                    new_errors=b,
                    exact_p=binomtest(a, a + b).pvalue if a + b else 1.0,
                )
            )
    report_csv(results / "subgroup_metrics.csv", metrics)
    report_csv(results / "paired_changes.csv", paired)
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("root", type=Path)
    main(a.parse_args().root)
