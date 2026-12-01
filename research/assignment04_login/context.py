import hashlib, math, re
from urllib.parse import urljoin, urlsplit
from lxml import html
from phishing_url.url_cleaning import registered_domain
from research.multimodal_dev.features import SEMANTIC_NAMES
from research.full_model_v2.features import FEATURES


def h(x):
    return hashlib.sha256(x.encode()).hexdigest()


def canonical(u):
    try:
        p = urlsplit(u)
        return (
            (p.hostname or "").lower().removeprefix("www."),
            p.path.strip("/").lower(),
        )
    except (ValueError, UnicodeError):
        return ("", "")


def describe(markup, url, start=None, scan=None):
    d = html.document_fromstring(
        markup, parser=html.HTMLParser(no_network=True, recover=True)
    )
    text = " ".join(
        " ".join(
            d.xpath(
                "//body//text()[not(ancestor::script or ancestor::style or ancestor::template or ancestor::noscript)]"
            )
        ).split()
    )
    words = len(re.findall(r"\w+", text))
    tags = sum(isinstance(e.tag, str) for e in d.iter())
    inputs = d.xpath("//input")
    cred = any(
        (e.get("type") or "").lower() == "password"
        or "one-time-code" == (e.get("autocomplete") or "").lower()
        for e in inputs
    )
    identity = any(
        (e.get("type") or "").lower() == "email"
        or re.search(
            r"username|user.?id|login|email",
            " ".join(e.get(k) or "" for k in ("name", "id", "autocomplete")),
            re.I,
        )
        for e in inputs
    )
    auth = bool(
        re.search(
            r"\b(log\s?in|sign\s?in|password|authenticate|single sign.on)\b|登入|登錄|connexion|iniciar sesi",
            text,
            re.I,
        )
    )
    refresh = False
    for e in d.xpath("//meta[@http-equiv]"):
        if (e.get("http-equiv") or "").lower() == "refresh":
            m = re.search(r"url\s*=\s*(.+)", e.get("content") or "", re.I)
            if m and canonical(urljoin(url, m[1].strip(" '\""))) != canonical(url):
                refresh = True
    # Only use explicit navigation evidence. A subresource's redirect cannot qualify a page.
    nav = bool(start and canonical(start) != canonical(url))
    root = canonical(url)[1] in (
        "",
        "index.html",
        "index.htm",
        "index.php",
        "default.aspx",
    )
    label = (
        "login"
        if cred or (identity and auth)
        else "redirect"
        if refresh or nav
        else "sparse_home"
        if root and words <= 160
        else "other"
    )
    reason = (
        "credential_or_identity_login"
        if label == "login"
        else ("meta_refresh" if refresh else "changed_origin_or_path")
        if label == "redirect"
        else "root_and_low_word_count"
        if label == "sparse_home"
        else "outside_target"
    )
    external_form = 0
    typed = 0
    for form in d.xpath("//form"):
        fld = form.xpath(".//input")
        sens = any((i.get("type") or "").lower() in ("password", "email") for i in fld)
        action = urljoin(url, form.get("action") or url)
        if sens:
            typed += 1
            try:
                external_form += int(
                    registered_domain(action) != registered_domain(url)
                    and urlsplit(action).scheme in ("https", "http")
                )
            except (ValueError, UnicodeError):
                pass
    return dict(
        role=label,
        role_evidence=reason,
        small=int(tags < 200),
        tag_n=tags,
        word_n=words,
        declared_redirect=int(refresh),
        observed_navigation=(int(nav) if start else None),
        secret=int(cred),
        identity_input=int(bool(identity)),
        has_sensitive_offsite_form=int(external_form > 0),
        claim_root=int(root),
    )
