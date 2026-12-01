"""Replay downloadable public research weights on saved evidence."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib

from research.full_model_v2.model import usable, validate
from research.full_model_v2.prepare import SCHEMA
from research.submission_v3.pipeline import read_rows

from .http_selection import probability as http_probability
from .model import get_scores, inference_rows, matrix
from .predict import record
from .public_fit import SPECS, scores
from .review_feedback import (
    feature_row,
    load_feedback,
)
from .review_feedback import (
    probability as feedback_probability,
)
from .visual_complement import augmented
from .visual_replication import matrix as visual_matrix


def verified(folder, filename, manifest="manifest.json"):
    info = json.loads((folder / manifest).read_bytes())
    path = folder / filename
    if hashlib.sha256(path.read_bytes()).hexdigest() != info["weights_sha256"]:
        raise ValueError("weights digest mismatch")
    return joblib.load(path), info["weights_sha256"]


def emit_scores(
    rows,
    static,
    native=None,
    blend=None,
    lexical=None,
    visual=None,
    visual_margin=False,
    http_policy=None,
    review_feedback=None,
):
    feedback = load_feedback(review_feedback) if review_feedback else None
    if feedback and not (native and visual and blend and visual_margin):
        raise ValueError(
            "review feedback requires native, visual, blend and visual-margin"
        )
    sr, ss = verified(static, "static_heads.joblib")
    nr, ns = verified(native / "model", "heads.joblib") if native else (None, None)
    lx, _ = verified(lexical, "url_only.joblib") if lexical else (None, None)
    image_heads, image_sha = (
        verified(visual, "visual_models.joblib") if visual else (None, None)
    )
    recipe = json.loads((blend / "policy.json").read_bytes()) if blend else None
    if recipe and (ss != recipe["static_sha256"] or ns != recipe["native_sha256"]):
        raise ValueError("policy refers to different component weights")
    if feedback:
        import hashlib

        digests = {
            "native": ns,
            "static": ss,
            "visual": image_sha,
            "blend_policy_sha256": hashlib.sha256(
                (blend / "policy.json").read_bytes()
            ).hexdigest(),
        }
        if digests != feedback[1]["component_digests"]:
            raise ValueError(
                "Review feedback refers to different base weights or fusion policy"
            )
    http = (
        json.loads((http_policy / "http_policy.json").read_bytes())
        if http_policy
        else None
    )
    if http and ns != http["native_weights_sha256"]:
        raise ValueError("HTTP policy refers to different native weights")
    inputs = [dict(r, schema=r.get("schema", SCHEMA)) for r in inference_rows(rows)]
    validate(inputs)
    for r in inputs:
        result = {}

        def add(key, score, cut):
            result[key] = {
                "score": float(score),
                "threshold": float(cut),
                "prediction": int(score >= cut),
            }

        has = {m: bool(usable([r], (m,))[0]) for m in ("url", "dom", "visual", "http")}
        if has["url"]:
            url = sr["heads"]["url"][1]
            add(
                "static_url",
                url.predict_proba(matrix([r], "url"))[0, 1],
                sr["thresholds"]["url"],
            )
            if lx:
                values = matrix([r], "url")[:, lx["mask"]]
                add(
                    "multisource_url",
                    lx["model"].predict_proba(values)[0, 1],
                    lx["threshold"],
                )
        recommended = "multisource_url" if lx and has["url"] else "static_url"
        if has["dom"]:
            add(
                "static_dom",
                get_scores({"dom": sr["heads"]["dom"]}, [r])["dom"][0],
                sr["thresholds"]["dom"],
            )
            recommended = "static_dom"
        if has["url"] and has["dom"] and "sem" in r:
            context = get_scores({"context105": sr["heads"]["context105"]}, [r])[
                "context105"
            ][0]
            add("static_context", context, sr["thresholds"]["context105"])
            recommended = "static_context"
        if nr:
            for name, required in (
                ("visual", "visual"),
                ("http20", "http"),
                ("http42", "http"),
                ("http54", "http"),
                ("dom", "dom"),
            ):
                if (
                    has[required]
                    and (name != "http54" or "net" in r)
                    and (name != "dom" or "sem" in r)
                ):
                    p = nr[name].predict_proba(matrix([r], SPECS[name][0]))[0, 1]
                    add("native_" + name, p, 0.5)
                    if recommended not in result:
                        recommended = "native_" + name
            if all(has.values()) and "net" in r and "sem" in r:
                for name, p in scores(nr, [r]).items():
                    add("native_" + name, p[0], 0.5)
                recommended = "native_fusion"
                if recipe:
                    w = recipe["static_weight"]
                    score = w * context + (1 - w) * result["native_fusion"]["score"]
                    add(
                        "cross_source_fusion",
                        score,
                        recipe["thresholds"]["cross_source_fusion"],
                    )
                    recommended = "cross_source_fusion"
        if (
            http
            and has["http"]
            and ("net" in r or not any("54" in key for key in http["components"]))
        ):
            value = http_probability(nr, [r], http["components"])[0]
            add("selected_http", value, http["training_cut"])
            if recommended not in result or recommended in (
                "native_http20",
                "native_http42",
                "native_http54",
            ):
                recommended = "selected_http"
        if image_heads and has["visual"]:
            for name, (head, threshold) in image_heads.items():
                if name == "url_visual" and not has["url"]:
                    continue
                value = head.predict_proba(visual_matrix([r], name))[0, 1]
                add("multisource_" + name, value, threshold)
            if has["url"] and not has["dom"]:
                recommended = "multisource_url_visual"
            elif recommended not in result or recommended == "native_visual":
                recommended = "multisource_visual"
            if "cross_source_fusion" in result:
                base = result["cross_source_fusion"]
                image = result["multisource_visual"]
                margin = augmented(
                    base["score"], base["threshold"], image["score"], image["threshold"]
                )
                add("source_fusion_plus_visual_margin", margin, 0.0)
                if visual_margin:
                    recommended = "source_fusion_plus_visual_margin"
        if feedback and recommended == "source_fusion_plus_visual_margin":
            vector = feature_row(r, {k: v["score"] for k, v in result.items()})
            if vector is not None:
                score = feedback_probability(feedback, [vector])[0]
                add("review_feedback_candidate", score, feedback[1]["cutoff"])
                recommended = "review_feedback_candidate"
        yield {
            "id": r.get("id"),
            "available": has,
            "route": recommended if recommended in result else "abstain",
            "models": result,
        }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--records", type=Path)
    group.add_argument("--url")
    group.add_argument("--capture", type=Path)
    p.add_argument("--html", type=Path)
    p.add_argument("--static", type=Path, required=True)
    p.add_argument("--native", type=Path)
    p.add_argument("--blend", type=Path)
    p.add_argument("--lexical", type=Path)
    p.add_argument("--visual", type=Path)
    p.add_argument("--visual-margin", action="store_true")
    p.add_argument(
        "--review-feedback",
        type=Path,
        help="Explicitly enable the human-feedback development candidate",
    )
    p.add_argument("--http-policy", type=Path)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.html and not a.url:
        p.error("--html requires --url")
    if a.blend and not a.native:
        p.error("--blend requires the corresponding --native model")
    if a.visual_margin and not (a.blend and a.visual):
        p.error("--visual-margin requires both --blend and --visual")
    if a.http_policy and not a.native:
        p.error("--http-policy requires --native")
    rows = (
        read_rows(a.records)
        if a.records
        else [record(a.url, a.html.read_text() if a.html else None, a.capture)]
    )
    with a.output.open("x") as f:
        for item in emit_scores(
            rows,
            a.static,
            a.native,
            a.blend,
            a.lexical,
            a.visual,
            a.visual_margin,
            a.http_policy,
            a.review_feedback,
        ):
            f.write(json.dumps(item, allow_nan=False) + "\n")
