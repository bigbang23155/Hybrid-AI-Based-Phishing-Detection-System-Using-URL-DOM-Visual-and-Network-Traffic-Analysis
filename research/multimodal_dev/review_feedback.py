"""Apply a development-only correction learned from human and archive evidence."""

import json
from pathlib import Path

import joblib
import numpy as np

from .features import HTTP_NAMES, SEMANTIC_NAMES

HEADS = (
    "native_url",
    "native_dom",
    "native_joint",
    "native_http20",
    "native_http54",
    "native_http54_tree",
    "static_context",
    "multisource_visual",
    "source_fusion_plus_visual_margin",
)
SEMANTIC = (
    "title_matches_domain",
    "heading_matches_domain",
    "form_with_secret",
    "sensitive_form_external",
    "credential_prompt_with_field",
    "identity_url_external_fraction",
    "same_domain_link_fraction",
    "script_external_fraction",
)
NETWORK = (
    "offsite_post_fraction",
    "first_party_fraction",
    "redirect_cross_fraction",
    "subresource_error_fraction",
)
NAMES = HEADS + SEMANTIC + NETWORK + ("submitted_final_domain_changed",)


def feature_row(row, scores):
    """Read scores, observed evidence and a domain relationship; never use domain identity."""
    sem = row.get("sem") or []
    net = row.get("net") or []
    if (
        any(k not in scores for k in HEADS)
        or len(sem) != len(SEMANTIC_NAMES)
        or len(net) != len(HTTP_NAMES)
        or all(x is None for x in sem)
        or all(x is None for x in net)
    ):
        return None
    a, b = row.get("submitted_sha256"), row.get("domain_sha256")
    changed = int(a != b) if a and b else None
    return (
        [scores[key] for key in HEADS]
        + [sem[SEMANTIC_NAMES.index(k)] for k in SEMANTIC]
        + [net[HTTP_NAMES.index(k)] for k in NETWORK]
        + [changed]
    )


def load_feedback(path):
    import hashlib

    folder = Path(path)
    meta = json.loads((folder / "correction.json").read_text())
    raw = (folder / "correction.joblib").read_bytes()
    if (
        hashlib.sha256(raw).hexdigest() != meta["sha256"]
        or tuple(meta["feature_names"]) != NAMES
    ):
        raise ValueError("Feedback file or feature registry mismatch")
    model = joblib.load(folder / "correction.joblib")
    return model, meta


def probability(bundle, values):
    model, meta = bundle
    x = np.asarray(values, dtype=float)
    if meta["family"] == "frozen":
        return (1 + x[:, HEADS.index("source_fusion_plus_visual_margin")]) / 2
    return model.predict_proba(x[:, : meta["n_features"]])[:, 1]
