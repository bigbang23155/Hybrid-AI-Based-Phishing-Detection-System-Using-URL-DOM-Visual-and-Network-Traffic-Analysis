"""Observed screen-to-origin relationships. Historical rank enters only together with corroboration."""

import re, math, hashlib
from urllib.parse import urlsplit
from vision import fold, origin_features, GENERIC
from visible import confirmed

AUTH = re.compile(
    r"\b(?:log\s?in|sign\s?in|log\s?on|password|passcode|connexion|anmelden|passwort|contrase.a|senha)\b",
    re.I,
)
AUTH_PATH = re.compile(
    r"(?:^|[/_.-])(?:login|logon|signin|sign-in|authenticate|authentication|sso|sign_in)(?:$|[/_.-])",
    re.I,
)


def path_hint(url):
    return bool(url and AUTH_PATH.search(urlsplit(url).path))


def rank_map(path):
    # A compact public list sorted by input rank, represented as domain hashes.
    with open(path, "rb") as f:
        return {
            hashlib.sha256(row.split(b",", 1)[1].strip().lower()).digest()[:12]: int(
                row.split(b",", 1)[0]
            )
            for row in f
            if b"," in row
        }


def compact_directory(directory):
    return {d for _, domains in directory for d in domains}


def features(
    host, domain, words, initial, directory, known, rank, dom_login, path_login
):
    txt = fold(" ".join(x[0] for x in words))
    text = " " + re.sub("[^a-z0-9]+", " ", txt) + " "
    top = (
        " "
        + re.sub(
            "[^a-z0-9]+",
            " ",
            fold(" ".join(x[0] for x in words if x[1] < 0.55 or x[2] > 0.03)),
        )
        + " "
    )
    joined = re.sub("[^a-z0-9]", "", text)
    digits = bool(re.search(r"\d", domain.split(".")[0]))
    base = domain.split(".")[0]
    tokens = re.findall("[a-z0-9]+", base)
    obscure = " ".join(tokens) in GENERIC
    site = host == domain or (
        host.endswith("." + domain)
        and host[: -(len(domain) + 1)]
        in (
            "www",
            "login",
            "signin",
            "sso",
            "id",
            "auth",
            "secure",
            "accounts",
            "account",
            "passport",
            "identity",
        )
    )
    verified_org = any(
        host == d or (site and domain == d) for d in (host, domain) if d in known
    )
    # Short acronyms must be displayed as their own word and belong to a directory-listed official origin.
    acronym = bool(
        verified_org and 3 <= len(base) <= 4 and " " + base + " " in top and not obscure
    )
    stem = bool(
        not obscure
        and not digits
        and len(base) >= 5
        and ((" " + base + " " in text) or (len(base) >= 8 and base in joined))
    )
    org = origin_features(domain, host, words, directory)
    matched = bool(org[3] or acronym or stem)
    form = confirmed(words)
    named_auth = bool(AUTH.search(txt))
    eligible = bool(
        dom_login
        or form
        or (path_login and named_auth)
        or (site and verified_org and named_auth)
    )
    supported = bool(eligible and site and (matched or form or path_login))
    ranked = int(bool(rank) and supported)
    strength = (1 - math.log10(max(1, rank)) / 6) if ranked else 0.0
    vals = org + [
        float(form),
        int(named_auth),
        int(acronym),
        int(stem),
        int(verified_org and matched),
        int(site and matched),
        int(supported and matched),
        ranked,
        float(strength),
        int(ranked and matched),
    ]
    stratum = (
        "identity"
        if eligible and site and matched
        else "history"
        if ranked
        else "other"
    )
    return vals, stratum, eligible
