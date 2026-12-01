"""Replay a login candidate offline from a screenshot or a saved four-modality capture."""

import argparse, hashlib, json, subprocess
from pathlib import Path
from urllib.parse import urlsplit
import numpy as np, joblib
from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import FEATURES, visual_features
from research.multimodal_dev.model import matrix
from research.multimodal_dev.public_fit import SPECS
from research.multimodal_dev.predict import record
from vision import measure, make_directory, origin_features, fold
from model import vector, apply, scores, centered, gate_row
from embedding import session, encode
from binding import compact_directory, features as bound_features, path_hint
from detail import words as detail_words
from refine import corrected, predict as bind_predict
from triage import disposition


def load(folder):
    meta = json.loads((folder / "manifest.json").read_text())
    for f, d in meta["files"].items():
        if hashlib.sha256((folder / f).read_bytes()).hexdigest() != d:
            raise ValueError("Bundle digest mismatch")
    banks = make_directory(json.loads((folder / "brands.json").read_text()))
    keys = np.load(folder / "historical_rank_keys.npy", allow_pickle=False)
    return dict(
        upper=json.loads((folder / "triage_policy.json").read_text())["upper"],
        detail=joblib.load(folder / "highres_heads.joblib"),
        known=compact_directory(banks),
        rank_index={v.tobytes(): i for i, v in enumerate(keys, 1)},
        heads=joblib.load(folder / "heads.joblib"),
        baseline=joblib.load(folder / "frozen_heads.joblib"),
        brands=banks,
        folder=folder,
        cnn=None,
    )


def domain_context(url):
    if not url:
        return None
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Expected HTTP(S) observed page URL")
    return registered_domain(url), u.hostname.lower()


def score_image(b, bundle, url=None, dom_login=False):
    base = bundle["baseline"]["external_visual"]
    raw = visual_features(b)
    vf = [raw[k] for k in FEATURES["visual"]]
    old = float(base.predict_proba([vf])[0, 1])
    margin = centered(old, 0.4)
    result = dict(
        visual_probability=old,
        visual_original=margin,
        visual_candidate=margin,
        visual_prediction=int(margin >= 0),
        branch="frozen",
        disposition="normal" if margin < 0 else "needs_more_evidence",
    )
    try:
        info = measure(b)
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError):
        result["reason"] = "ocr_unavailable"
        return result
    text = fold(" ".join(t for t, _, _ in info["words"]))
    visible = bool(
        info["strong"]
        and (
            info["weak"]
            or "password" in text
            or "passcode" in text
            or "username" in text
        )
    )
    observed = domain_context(url)
    row = dict(
        frozen=old,
        pixels=vf,
        layout=info["layout"],
        gate=bool(dom_login or visible),
        pixel_gate=visible,
        origin=origin_features(*observed, info["words"], bundle["brands"])
        if observed
        else [],
        embedding=[],
    )
    if observed:
        try:
            high = detail_words(b) + info["words"]
        except (OSError, ValueError, subprocess.SubprocessError):
            high = info["words"]
        domain, host = observed
        rank = bundle["rank_index"].get(
            hashlib.sha256(domain.encode()).digest()[:12], 0
        )
        bind, st, gate = bound_features(
            host,
            domain,
            high,
            info,
            bundle["brands"],
            bundle["known"],
            rank,
            dom_login,
            path_hint(url) if not dom_login else False,
        )
        row["binding"] = dict(bind=bind, stratum=st, gate=gate)
        head = bundle["detail"]["origin_detail"]
        family = head["family"]
        if not gate or margin < 0:
            result["reason"] = "outside_login_gate_or_already_negative"
            return result
        if family == "paired_deep":
            if bundle["cnn"] is None:
                bundle["cnn"] = session(bundle["folder"] / "pooled.onnx")
            row["embedding"] = encode(bundle["cnn"], [b])[0]
        score = float(bind_predict(head["model"], [row], family)[0])
        new = corrected(row, score, head["cuts"], family)
        result.update(
            visual_candidate=new,
            visual_prediction=int(new >= 0),
            branch="origin_detail",
            disposition=disposition(new, score, gate, bundle["upper"]),
            reason="login_candidate",
            witness_score=score,
            witness_threshold=head["cuts"][st],
        )
        return result
    branch = "pixels_strict"
    m = bundle["heads"][branch]
    name = m["family"]
    if not gate_row(row, name)["gate"] or margin < 0:
        result["reason"] = "outside_login_gate_or_already_negative"
        return result
    if name.startswith(("deep", "joint")):
        if bundle["cnn"] is None:
            bundle["cnn"] = session(bundle["folder"] / "pooled.onnx")
        row["embedding"] = encode(bundle["cnn"], [b])[0]
    value = float(scores(m["model"], name, [vector(row, name)])[0])
    new = apply(gate_row(row, name), value, m["cut"])
    result.update(
        visual_candidate=new,
        visual_prediction=int(new >= 0),
        branch=branch,
        reason="login_candidate",
        witness_score=value,
        witness_threshold=m["cut"],
    )
    return result


def diagnostic_capture(folder, bundle):
    from context import describe

    scan = json.loads((folder / "result.json").read_text())
    uid = scan["task"]["uuid"]
    if folder.name != uid:
        raise ValueError("Capture ID disagrees with metadata")
    url = scan["page"]["url"]
    markup = (folder / "dom.html").read_text(encoding="utf-8-sig")
    dom = describe(markup, url, scan["task"]["url"])["role"] == "login"
    result = score_image((folder / "screenshot.png").read_bytes(), bundle, url, dom)
    row = record(None, capture=folder)
    heads = bundle["baseline"]
    specs = dict(
        static_context="extended",
        **{k: SPECS[k][0] for k in ("dom", "joint", "http20", "http54", "http54_tree")},
    )
    c = {
        k: heads[k].predict_proba(matrix([row], rep))[0, 1] for k, rep in specs.items()
    }
    http = np.mean([c[k] for k in ("http20", "http54", "http54_tree")])
    stat = 0.25 * c["static_context"] + 0.75 * (
        0.4 * c["joint"] + 0.4 * http + 0.2 * c["dom"]
    )
    old = 0.85 * centered(stat, 0.45) + 0.15 * result["visual_original"]
    # Limit the four-modality intervention to independently DOM-confirmed login pages.
    new = (
        old + 0.15 * (result["visual_candidate"] - result["visual_original"])
        if dom
        else old
    )
    result.update(
        capture_id=uid,
        fusion_original=float(old),
        fusion_candidate=float(new),
        fusion_original_prediction=int(old >= 0),
        fusion_candidate_prediction=int(new >= 0),
    )
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--screenshot", type=Path)
    g.add_argument("--capture", type=Path)
    p.add_argument("--observed-url")
    p.add_argument("--bundle", type=Path, required=True)
    a = p.parse_args()
    if a.observed_url and a.capture:
        p.error("Capture supplies the observed URL")
    bundle = load(a.bundle)
    result = (
        diagnostic_capture(a.capture, bundle)
        if a.capture
        else score_image(a.screenshot.read_bytes(), bundle, a.observed_url)
    )
    print(json.dumps(result, allow_nan=False, indent=2))


if __name__ == "__main__":
    main()
