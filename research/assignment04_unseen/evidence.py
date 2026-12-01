"""Extract offline evidence. No links, scripts, or forms are executed."""

import hashlib
import math
import re
from functools import lru_cache
from io import BytesIO
from urllib.parse import urljoin, urlsplit

import numpy as np
from lxml import etree, html
from PIL import Image, ImageOps
from phishing_url.url_cleaning import registered_domain
import tldextract
import ipaddress

_PRIVATE_PSL = tldextract.TLDExtract(
    suffix_list_urls=(), include_psl_private_domains=True
)


@lru_cache(maxsize=50000)
def owner(host):
    if not host:
        return ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        match = _PRIVATE_PSL(host)
        return match.top_domain_under_public_suffix or host


def key(s):
    return hashlib.sha256(s.encode()).hexdigest()


@lru_cache(maxsize=50000)
def site(host):
    return registered_domain("https://" + host) if host else ""


def target(base, ref):
    try:
        u = urlsplit(urljoin(base, ref))
        return owner(u.hostname or "") if u.scheme in ("http", "https") else ""
    except (ValueError, UnicodeError):
        return ""


def tokens(t):
    return set(re.findall(r"[^\W\d_]{3,}", t.lower())) - {
        "www",
        "https",
        "html",
        "index",
        "com",
        "org",
        "net",
        "the",
        "your",
        "login",
        "sign",
        "account",
        "home",
        "page",
        "official",
        "and",
        "for",
        "with",
        "password",
    }


DOM_NAMES = "password identity otp forms_links same_form external_form implicit_form insecure_form post_form secure_page external_base links_internal links_external support_onsite privacy_onsite auth_links_onsite title_host_agreement canonical_same canonical_other refresh foreign_resource_fraction scripts_local_fraction path_depth path_auth host_depth".split()


def surface(markup, url):
    d = html.document_fromstring(
        markup.encode() if isinstance(markup, str) else markup,
        parser=html.HTMLParser(no_network=True, recover=True, encoding="utf-8"),
    )
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    domain = owner(host)
    text = " ".join(d.xpath("//title/text() | //h1/text()"))[:2000]
    bases = d.xpath("//base[@href]/@href")
    base = urljoin(url, bases[0]) if bases else url
    forms = d.xpath("//form")
    ids = d.xpath("//input")
    types = [(e.get("type") or "").lower() for e in ids]
    pwd = "password" in types
    ident = any(
        i.get("type", "").lower() == "email"
        or re.search(
            r"user.?name|user.?id|email|login",
            " ".join(i.get(k, "") for k in ("name", "id", "autocomplete")),
            re.I,
        )
        for i in ids
    )
    otp = any(i.get("autocomplete", "").lower() == "one-time-code" for i in ids)
    body = " ".join(
        d.xpath(
            "//body//text()[not(ancestor::script or ancestor::style or ancestor::template or ancestor::noscript)]"
        )
    )[:100000]
    login = bool(
        pwd
        or otp
        or ident
        and re.search(
            r"\blog\s?in|\bsign\s?in|password|authenticate|登入|connexion|iniciar sesi",
            body,
            re.I,
        )
    )
    sens = [
        f
        for f in forms
        if f.xpath(
            ".//input[translate(@type,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='password' or translate(@type,'EMAIL','email')='email' or @autocomplete='one-time-code']"
        )
    ]
    destinations = [
        target(base, f.get("action")) if f.get("action") else domain for f in sens
    ]
    links = []
    for a in d.xpath("//a[@href]")[:250]:
        href = a.get("href").strip()
        if href.startswith("#") or not href:
            continue
        dest = target(base, href)
        if dest:
            links.append(
                (dest == domain, (href + " " + " ".join(a.itertext())[:100]).lower())
            )

    def local_link(pattern):
        return int(any(same and re.search(pattern, t) for same, t in links))

    ext = sum(not same for same, _ in links)
    can = [
        target(base, l.get("href", ""))
        for l in d.xpath("//link[@href]")
        if "canonical" in l.get("rel", "").lower().split()
    ]
    resources = [
        target(base, x) for x in d.xpath("//script/@src|//img/@src|//link/@href")[:250]
    ]
    scripts = [target(base, x) for x in d.xpath("//script/@src")[:100]]
    host_parts = tokens(domain.partition(".")[0])
    title_parts = tokens(text)
    vals = [
        pwd,
        bool(ident),
        otp,
        math.log1p(len(forms)),
        domain in destinations,
        any(t and t != domain for t in destinations),
        any(not (f.get("action") or "").strip() for f in sens),
        any(urljoin(base, f.get("action") or url).startswith("http:") for f in sens),
        any(f.get("method", "").lower() == "post" for f in sens),
        parsed.scheme == "https",
        bool(bases and target(url, base) != domain),
        math.log1p(len(links) - ext),
        math.log1p(ext),
        local_link(r"contact|support|help"),
        local_link(r"privacy|terms|legal"),
        local_link(r"register|reset|recover|forgot|signup"),
        bool(title_parts & host_parts),
        domain in can,
        any(t and t != domain for t in can),
        bool(d.xpath("//meta[translate(@http-equiv,'REFSH','refsh')='refresh']")),
        sum(t != domain for t in resources if t) / max(1, len(resources)),
        scripts.count(domain) / max(1, len(scripts)),
        math.log1p(len([x for x in parsed.path.split("/") if x])),
        bool(re.search(r"log.?in|sign.?in|auth|account", parsed.path, re.I)),
        max(0, len(host.split(".")) - len(domain.split("."))),
    ]
    tags = " ".join(e.tag for e in d.iter() if isinstance(e.tag, str))
    return dict(
        dom=list(map(float, vals)),
        login=login,
        template=key(tags),
        title_tokens=sorted(title_parts),
        path=parsed.path or "/",
        domain=site(host),
        tenant=(domain != site(host)),
    )


def glimpse(blob):
    """Two views: complete viewport and non-background content with a 4-by-4 spatial grid."""
    with Image.open(BytesIO(blob)) as im:
        im.thumbnail((760, 760))
        rgb = np.asarray(im.convert("RGB"), dtype=float) / 255
    border = np.median(np.vstack([rgb[0], rgb[-1], rgb[:, 0], rgb[:, -1]]), axis=0)
    active = np.max(np.abs(rgb - border), axis=2) > 0.13
    ys, xs = np.where(active)
    crop = rgb
    if len(xs) > 16:
        y0, y1 = np.percentile(ys, [1, 99]).astype(int)
        x0, x1 = np.percentile(xs, [1, 99]).astype(int)
        crop = rgb[y0 : y1 + 1, x0 : x1 + 1]
    out = []
    for view in (rgb, crop):
        a = (
            np.asarray(
                Image.fromarray(np.uint8(view * 255)).resize(
                    (96, 96), Image.Resampling.BILINEAR
                ),
                float,
            )
            / 255
        )
        gray = a @ np.array([0.299, 0.587, 0.114])
        dx = np.abs(np.diff(gray, axis=1, prepend=gray[:, :1]))
        dy = np.abs(np.diff(gray, axis=0, prepend=gray[:1, :]))
        for q in (gray, np.maximum(dx, dy) > 0.10, a.max(2) - a.min(2), dy > 0.09):
            out.extend(q.reshape(4, 24, 4, 24).mean((1, 3)).ravel().tolist())
    small = (
        Image.fromarray(np.uint8(rgb * 255))
        .convert("L")
        .resize((9, 8), Image.Resampling.LANCZOS)
    )
    z = np.asarray(small)
    dh = f"{int.from_bytes(np.packbits(z[:, 1:] > z[:, :-1]).tobytes(), 'big'):016x}"
    return out, dh
