"""Offline identity, credential context and observed traffic relationships."""

import hashlib
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urljoin, urlsplit

import numpy as np
from lxml import html

from phishing_url.url_cleaning import registered_domain
from research.full_model_v2.features import dom_features, url_features, vector
from research.submission_v3.challenge import digest

WORD = re.compile(r"[^\W_]+", re.UNICODE)
CREDENTIAL = re.compile(
    r"password|passcode|credential|verification code|one.time|密碼|驗證碼|contrase[ñn]a|mot de passe|senha|パスワード",
    re.IGNORECASE,
)
ACTION = re.compile(
    r"sign.?in|log.?in|verify|re.?authenticate|系統登入|登入|認證|認証|iniciar sesi[oó]n|connexion|entrar",
    re.IGNORECASE,
)
FINANCE = re.compile(
    r"card number|security code|wallet|recovery phrase|信用卡|助記詞|口座",
    re.IGNORECASE,
)


def log(n):
    return math.log1p(n)


def division(a, b):
    return a / b if b else 0.0


@lru_cache(maxsize=30000)
def root(host):
    try:
        return registered_domain("https://" + host) if host else ""
    except ValueError:
        return ""


def resolve(base, ref):
    try:
        u = urlsplit(urljoin(base, (ref or "").strip()))
        if u.scheme.lower() not in ("http", "https") or not u.hostname:
            return ""
        return root(u.hostname)
    except (ValueError, UnicodeError):
        return ""


def token_set(s):
    return set(WORD.findall(s.lower()))


def page(html_text, url):
    if not html_text or len(html_text.encode()) > 2 * 1024 * 1024:
        raise ValueError("invalid markup length")
    parser = html.HTMLParser(recover=True, no_network=True, remove_comments=True)
    doc = html.document_fromstring(html_text, parser=parser)
    site = resolve(url, url)
    base_tags = doc.xpath("//base[@href]")
    base = url
    if base_tags and resolve(url, base_tags[0].get("href")):
        base = urljoin(url, base_tags[0].get("href"))
    text = " ".join(
        " ".join(
            doc.xpath(
                "//body//text()[not(ancestor::script or ancestor::style or ancestor::noscript or ancestor::template)]"
            )
        ).split()
    )
    title = " ".join(doc.xpath("//title/text()"))
    forms = doc.xpath("//form")
    inputs = doc.xpath("//input")
    links = doc.xpath("//a[@href]")
    imgs = doc.xpath("//img")
    scripts = doc.xpath("//script[@src]")

    def ext(v):
        dest = resolve(base, v)
        return bool(dest and dest != site)

    def types(el):
        return (el.get("type") or "text").strip().lower()

    secret = [
        i
        for i in inputs
        if types(i) == "password"
        or (i.get("autocomplete") or "").lower()
        in ("current-password", "new-password", "one-time-code")
    ]
    identity = [
        i
        for i in inputs
        if types(i) == "email"
        or re.search(
            "user|email|mail|phone",
            " ".join(i.get(k) or "" for k in ["name", "id", "autocomplete"]),
            re.IGNORECASE,
        )
    ]
    relevant_forms = [
        f for f in forms if any(x in f.iterdescendants() for x in secret + identity)
    ]
    external_forms = sum(ext(f.get("action") or base) for f in forms)
    form_posts = sum((f.get("method") or "").lower() == "post" for f in forms)
    targets = [resolve(base, a.get("href")) for a in links]
    targets = [d for d in targets if d]
    counts = Counter(targets)
    total = len(targets)
    canonical = doc.xpath(
        '//link[contains(concat(" ",normalize-space(@rel)," ")," canonical ")]/@href'
    )
    og = doc.xpath('//meta[@property="og:url"]/@content')
    claims = canonical[:1] + og[:1]
    icon = doc.xpath('//link[contains(@rel,"icon")]/@href')
    site_words = token_set(site.split(".")[0])
    title_words = token_set(title)
    heading = " ".join(doc.xpath("//h1//text() | //h2//text()"))
    prompts = bool(CREDENTIAL.search(text))
    auth = bool(ACTION.search(text))
    money = bool(FINANCE.search(text))
    signals = [
        log(len(text.split())),
        log(len(set(text.lower().split()))),
        log(len(heading.split())),
        int(bool(title.strip())),
        int(bool(site_words & title_words)),
        int(bool(site_words & token_set(heading))),
        log(len(forms)),
        log(len(identity)),
        log(len(secret)),
        int(bool(forms and secret)),
        int(bool(identity and secret)),
        int(prompts),
        int(auth),
        int(money),
        int(bool((auth or prompts) and (secret or identity))),
        int(bool(money and (secret or identity))),
        division(external_forms, len(forms)),
        int(any(ext(f.get("action") or base) for f in relevant_forms)),
        division(form_posts, len(forms)),
        int(bool(claims)),
        division(sum(ext(c) for c in claims), len(claims)),
        division(sum(ext(c) for c in icon), len(icon)),
        int(bool(secret) and any(ext(i) for i in icon)),
        division(counts.get(site, 0), total),
        division(max(counts.values(), default=0), total),
        log(len(counts)),
        division(sum(ext(i.get("src")) for i in imgs), len(imgs)),
        division(sum(ext(i.get("src")) for i in scripts), len(scripts)),
        log(len(doc.xpath("//article|//main|//section|//nav|//footer"))),
        log(len(doc.xpath("//label"))),
        int(bool(doc.xpath("//iframe[@src]")) and bool(secret)),
        log(len(doc.xpath('//button|//input[@type="submit"]'))),
        int(bool(doc.xpath('//meta[@http-equiv="refresh" or @http-equiv="Refresh"]'))),
        int(bool(base_tags) and resolve(url, base) != site),
    ]
    normalized = " ".join(WORD.findall(re.sub(r"\d+", "0", text.lower())))
    ts = [el.tag.lower() for el in doc.iter() if isinstance(el.tag, str)]
    # A bounded canonical sketch for near duplicates. Estimate Jaccard by exact
    # intersection on the union's bottom 64 hashes (shared bottom-k).
    shingles = {
        int.from_bytes(
            hashlib.blake2b(" ".join(ts[i : i + 7]).encode(), digest_size=8).digest(),
            "big",
        )
        for i in range(len(ts) - 6)
    }
    sketch = sorted(shingles)[:64]
    return (
        signals,
        digest(normalized) if len(normalized) >= 80 else None,
        sketch,
        len(ts),
    )


SEMANTIC_NAMES = (
    "log_words",
    "log_unique_words",
    "log_heading_words",
    "title_present",
    "title_matches_domain",
    "heading_matches_domain",
    "log_forms",
    "log_identity_fields",
    "log_secret_fields",
    "form_with_secret",
    "identity_and_secret",
    "credential_text",
    "authentication_text",
    "financial_text",
    "credential_prompt_with_field",
    "financial_prompt_with_field",
    "external_form_fraction",
    "sensitive_form_external",
    "post_form_fraction",
    "canonical_or_og_present",
    "identity_url_external_fraction",
    "icon_external_fraction",
    "external_icon_with_secret",
    "same_domain_link_fraction",
    "dominant_link_domain_fraction",
    "log_link_domains",
    "image_external_fraction",
    "script_external_fraction",
    "log_semantic_sections",
    "log_labels",
    "iframe_with_secret",
    "log_submit_controls",
    "refresh_declared",
    "external_base",
)
HTTP_NAMES = (
    "primary_response_domain_matches",
    "post_fraction",
    "offsite_post_fraction",
    "first_party_fraction",
    "document_fraction",
    "subresource_error_fraction",
    "redirect_chain_log",
    "redirect_cross_fraction",
    "script_first_party_fraction",
    "logged_third_party_diversity",
    "main_security_headers_observed",
    "main_security_headers_fraction",
)


def traffic(scan):
    req = scan.get("data", {}).get("requests")
    if not isinstance(req, list) or not req:
        return [None] * len(HTTP_NAMES)
    site = resolve(scan["page"]["url"], scan["page"]["url"])
    destinations = []
    methods = []
    posts_out = 0
    scripts = []
    docs = []
    errors = []
    hops = []
    main = None
    for entry in req:
        request = entry.get("request") or {}
        wire = request.get("request") or {}
        response = (entry.get("response") or {}).get("response") or {}
        dest = resolve(scan["page"]["url"], wire.get("url")) if wire.get("url") else ""
        if dest:
            destinations.append(dest)
        if wire.get("method"):
            method = wire["method"].upper()
            methods.append(method)
            posts_out += int(method == "POST" and bool(dest) and dest != site)
        typ = (request.get("type") or "").lower()
        if typ:
            docs.append(typ == "document")
        if typ == "script" and dest:
            scripts.append(dest == site)
        status = response.get("status")
        if typ != "document" and isinstance(status, int):
            errors.append(status >= 400)
        if request.get("primaryRequest"):
            main = response
        for prev in entry.get("requests") or []:
            if isinstance(prev, dict):
                u = (prev.get("request") or {}).get("url")
                if u:
                    hops.append(resolve(scan["page"]["url"], u))
    headers = {str(k).lower() for k in (main or {}).get("headers", {})}
    observed = bool(main is not None and isinstance(main.get("headers"), dict))
    mean = lambda vs: float(np.mean(vs)) if len(vs) else None
    return [
        int(resolve(scan["page"]["url"], main["url"]) == site)
        if main and main.get("url")
        else None,
        mean([m == "POST" for m in methods]),
        division(posts_out, len(methods)) if methods else None,
        mean([d == site for d in destinations]),
        mean(docs),
        mean(errors),
        log(len(hops)),
        mean([d != site for d in hops if d]),
        mean(scripts),
        log(len(set(destinations) - {site})) if destinations else None,
        int(observed),
        len(
            headers
            & {
                "content-security-policy",
                "strict-transport-security",
                "x-frame-options",
                "x-content-type-options",
            }
        )
        / 4
        if observed
        else None,
    ]


def static_vectors(markup, url):
    semantic, visible, sketch, n = page(markup, url)
    orig = dom_features(markup, url)
    return (
        vector("url", url_features(url)),
        vector("dom", orig),
        semantic,
        visible,
        sketch,
        n,
    )
