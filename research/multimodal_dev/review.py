"""Export a blinded local review queue and a separate development error ledger."""

import argparse
import shutil
from pathlib import Path

import pandas as pd

from research.submission_v3.challenge import digest
from research.submission_v3.pipeline import read_rows, write_json

from .evaluate import ci
from .features import SEMANTIC_NAMES


def run(records, captures, results, output):
    source = read_rows(records)
    rows = {r["id"]: r for r in source}
    d = pd.read_csv(results / "predictions.csv")
    p = d[d.method.eq("candidate")].set_index("id")
    only = [
        "v31",
        "v31_http",
        "chosen_http",
        "native_native_dom",
        "native_visual",
        "static_url",
    ]
    scores = {m: d[d.method.eq(m)].set_index("id") for m in only}
    ledger = []
    for uid, r in rows.items():
        a = p.loc[uid]
        sem = dict(zip(SEMANTIC_NAMES, r["sem"]))
        fs = r["features"]
        x = {
            "id": uid,
            "group": r["group"],
            "label": r["label"],
            "label_source": r["label_source"],
            "sector": r.get("negative_sector"),
            "stratum": r["stratum"],
            "error": "FP"
            if a.prediction and not r["label"]
            else "FN"
            if not a.prediction and r["label"]
            else "correct",
            "tags": fs["dom"][0],
            "forms": fs["dom"][1],
            "password_fields": fs["dom"][3],
            "requests": fs["http"][0],
            "credential_prompt_with_field": sem["credential_prompt_with_field"],
            "external_sensitive_form": sem["sensitive_form_external"],
            "identity_url_external_fraction": sem["identity_url_external_fraction"],
            "score": a.score,
            "threshold": a.threshold,
        }
        for m, ds in scores.items():
            if uid in ds.index:
                x[m + "_score"] = ds.loc[uid].score
                x[m + "_prediction"] = ds.loc[uid].prediction
        ledger.append(x)
    output.mkdir()
    frame = pd.DataFrame(ledger)
    frame.to_csv(output / "error_ledger.csv", index=False)
    frame.groupby(["label", "stratum", "error"], dropna=False).agg(
        n=("id", "size"),
        median_tags=("tags", "median"),
        median_forms=("forms", "median"),
        median_requests=("requests", "median"),
        password_present=("password_fields", lambda x: (x > 0).sum()),
    ).to_csv(output / "error_profiles.csv")
    sector = []
    for (source_type, level), g in frame[frame.label == 0].groupby(
        ["sector", "stratum"], dropna=False
    ):
        bad = int((g.error == "FP").sum())
        lo, hi = ci(bad, len(g))
        sector.append(
            {
                "sector": source_type,
                "stratum": level,
                "n": len(g),
                "fp": bad,
                "fpr": bad / len(g),
                "ci_low": lo,
                "ci_high": hi,
            }
        )
    pd.DataFrame(sector).to_csv(output / "benign_sectors.csv", index=False)
    manifest = []
    reviewdir = output / "blind_review"
    reviewdir.mkdir()
    (reviewdir / "images").mkdir()
    chosen = []
    for _, cell in frame.groupby(["label", "stratum"]):
        ids = sorted(cell.id, key=lambda uid: digest("blinded-queue-494:" + uid))[:6]
        chosen += ids
    for uid in sorted(chosen, key=lambda uid: digest("review-order-494:" + uid)):
        token = digest("review-token-494-" + uid)[:14]
        r = rows[uid]
        f = r["features"]
        img = "images/" + token + ".png"
        shutil.copyfile(captures / uid / "screenshot.png", reviewdir / img)
        # Never embed identities, account data, URLs or source verdicts in the CSV.
        manifest.append(
            {
                "review_id": token,
                "screenshot": img,
                "form_count": f["dom"][1],
                "password_field_count": f["dom"][3],
                "external_form_action_fraction": r["sem"][
                    SEMANTIC_NAMES.index("external_form_fraction")
                ],
                "observed_http_requests": f["http"][0],
                "review_label": "",
                "evidence": "",
                "capture_quality": "",
                "confidence": "",
            }
        )
    pd.DataFrame(manifest).to_csv(reviewdir / "review_form.csv", index=False)
    (reviewdir / "Instructions.md").write_text("""# Independent review of archived pages

Give each reviewer a separate copy of this folder. Open the saved images offline. The table contains observations obtained from the same capture. Record phishing, benign, or insufficient evidence. An official-looking design or credential field alone cannot establish the label. Record the visible request or identity inconsistency that supports the judgment, image quality and confidence. Allow insufficient evidence for ambiguous, redacted, expired, parked, error or incomplete pages. Reviewers should work independently. Keep the first two judgments before adjudicating differences. Retain an unresolved category if adjudication cannot establish a label.

After both copies are returned, compare observed agreement and Cohen’s kappa on the original three categories, report the confusion matrix and unresolved fraction, and document the reason for each change. This is a stratified review sample. The count of corrections in this queue alone does not estimate natural-traffic label prevalence.
""")
    pd.DataFrame(
        [
            {
                "review_id": digest("review-token-494-" + uid)[:14],
                "id": uid,
                "published_label": rows[uid]["label"],
            }
            for uid in chosen
        ]
    ).to_csv(output / "review_key_private.csv", index=False)
    write_json(
        output / "review_receipt.json",
        {
            "queued": len(chosen),
            "human_judgments_received": 0,
            "labels_changed": 0,
            "selection": "up to six deterministic cases per label and complexity cell, score-blind",
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("records", "captures", "results", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    run(**vars(p.parse_args()))
