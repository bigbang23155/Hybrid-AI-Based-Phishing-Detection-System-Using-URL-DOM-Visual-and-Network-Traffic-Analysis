"""Development-only sensitivity, cross-source transfer, and expert disagreement diagnostics."""

import csv, json, sys
from pathlib import Path
from collections import Counter
import numpy as np, joblib
from learner import fit, score
from routing import decision
from train_replay import metric, report_csv
from evidence import DOM_NAMES


def main(root):
    ds = [json.loads(l) for l in (root / "data/design.jsonl").open()]
    pred = {
        r["id"]: r
        for r in csv.DictReader(
            (root / "results/predictions.csv").open(encoding="utf-8-sig")
        )
    }
    model = joblib.load(root / "model/unseen.joblib")
    tr = [r for r in ds if r["panel"].endswith("_fit")]
    omitted = {
        "secure_page",
        "path_depth",
        "path_auth",
        "host_depth",
        "title_host_agreement",
    }
    size = {
        "links_internal",
        "links_external",
        "forms_links",
        "scripts_local_fraction",
        "foreign_resource_fraction",
    }
    results = []
    for name, omit, scope in [
        ("all_fields", set(), "both"),
        ("mask_url_and_title", omitted, "both"),
        ("mask_url_title_and_volume", omitted | size, "both"),
        ("other_source_full", set(), "Phish360"),
        ("other_source_masked", omitted | size, "Phish360"),
    ]:
        ix = [i for i, col in enumerate(DOM_NAMES) if col not in omit]

        def vec(r):
            return dict(r, dom=[r["dom"][i] for i in ix])

        train = [vec(r) for r in tr if scope == "both" or r["source"] == scope]
        # Match the original static learner family; no feature subsets or thresholds selected on test results.
        algo = (
            "extra_trees"
            if type(model["dom"]).__name__ == "ExtraTreesClassifier"
            else "logistic"
        )
        mod = fit(train, "dom", algo)
        for pan in ("new", "old63", "public_holdout"):
            rr = [r for r in ds if r["panel"] == pan]
            pp = mod.predict_proba([vec(r)["dom"] for r in rr])[:, 1]
            out = [dict(y=r["y"], p=float(p), row=r) for r, p in zip(rr, pp)]
            for part, sub in [
                ("all", out),
                (
                    "https_root_only",
                    [r for r in out if r["row"]["dom"][9] and r["row"]["dom"][22] == 0],
                ),
            ]:
                if sub:
                    results.append(
                        dict(
                            model=name,
                            panel=pan,
                            subset=part,
                            train=len(train),
                            **metric(sub, "p"),
                        )
                    )
    report_csv(root / "results/source_bias.csv", results)
    decisions = []
    cost = []
    for r in ds:
        if r["id"] not in pred:
            continue
        p = pred[r["id"]]
        if r["panel"] == "http_replay":
            full = float(p["frozen_four"])
            parts = score(model, r) if p["eligible"] == "True" else {}
            verdict = decision(
                parts.get("selected", full), parts.get("two_views"), full
            )
        else:
            v = float(p["two_views"]) if p.get("two_views") else None
            verdict = decision(float(p["selected"]), v)
        decisions.append(dict(id=r["id"], panel=r["panel"], y=r["y"], **verdict))
    for pan in ["new", "old63", "public_holdout", "http_replay"]:
        sl = [r for r in decisions if r["panel"] == pan]
        a = [r for r in sl if not r["requires_evidence"]]
        rev = [r for r in sl if r["requires_evidence"]]
        cost.append(
            dict(
                panel=pan,
                n=len(sl),
                referred=len(rev),
                referred_normal=sum(not r["y"] for r in rev),
                referred_phish=sum(r["y"] for r in rev),
                automatic=len(a),
                auto_FP=sum(r["prediction"] and not r["y"] for r in a),
                auto_FN=sum(not r["prediction"] and r["y"] for r in a),
                binary_FP=sum(r["prediction"] and not r["y"] for r in sl),
                binary_FN=sum(not r["prediction"] and r["y"] for r in sl),
            )
        )
    report_csv(root / "results/disposition.csv", decisions)
    report_csv(root / "results/referral_cost.csv", cost)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
