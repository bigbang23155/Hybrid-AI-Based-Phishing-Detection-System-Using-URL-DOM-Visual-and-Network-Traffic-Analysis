"""Page-declared identity, recovery and form semantics. Parses saved HTML only."""

import re
from urllib.parse import urljoin, urlsplit
from lxml import html
from evidence import owner, target, tokens

NAMES = [
    "local_recovery",
    "remote_recovery",
    "local_enroll",
    "local_help",
    "local_sso",
    "remote_sso",
    "remember_choice",
    "pass_autocomplete",
    "identity_autocomplete",
    "multiple_passwords",
    "password_plus_identity",
    "named_submit",
    "has_form_label",
    "same_origin_og",
    "other_origin_og",
    "org_meta_title",
    "org_meta_host",
    "icon_onsite",
    "noscript_notice",
    "social_login_copy",
    "js_action_only",
    "same_post",
    "foreign_post",
    "same_identity_links",
    "consistency_title_h1",
]


def features(markup, url):
    d = html.document_fromstring(
        markup.encode("utf-8", "replace"),
        parser=html.HTMLParser(no_network=True, encoding="utf-8", recover=True),
    )
    dom = owner(urlsplit(url).hostname or "")
    bs = d.xpath("//base[@href]/@href")
    base = urljoin(url, bs[0]) if bs else url
    vals = {k: False for k in NAMES}
    for a in d.xpath("//a[@href]")[:300]:
        ref = a.get("href", "").strip()
        site = target(base, ref)
        s = (ref + " " + " ".join(a.itertext())[:200]).lower()
        if not site or not ref or ref.startswith("#"):
            continue
        local = site == dom
        if re.search(
            r"forget|forgot|recover|reset.{0,10}pass|mot.de.passe.oubli|忘記", s
        ):
            vals["local_recovery" if local else "remote_recovery"] = True
        if local and re.search(r"register|create.{0,12}account|sign.?up|註冊", s):
            vals["local_enroll"] = True
        if local and re.search(r"support|help|contact", s):
            vals["local_help"] = True
        if re.search(r"/oauth|/saml|openid|single.sign|/sso", s):
            vals["local_sso" if local else "remote_sso"] = True
        if local and tokens(" ".join(a.itertext())[:90]) & tokens(dom.split(".")[0]):
            vals["same_identity_links"] = True
    inp = d.xpath("//input")
    types = [x.get("type", "").lower() for x in inp]
    ac = [x.get("autocomplete", "").lower() for x in inp]
    vals["pass_autocomplete"] = any(
        "current-password" in x or "new-password" in x for x in ac
    )
    vals["identity_autocomplete"] = any("username" in x or "email" in x for x in ac)
    vals["multiple_passwords"] = types.count("password") > 1
    for form in d.xpath("//form"):
        ins = form.xpath(".//input")
        if not any(i.get("type", "").lower() == "password" for i in ins):
            continue
        vals["password_plus_identity"] |= any(
            i.get("type", "").lower() == "email"
            or re.search(
                "email|user.?name|user.?id",
                i.get("name", "") + " " + i.get("autocomplete", ""),
                re.I,
            )
            is not None
            for i in ins
        )
        vals["has_form_label"] |= bool(
            form.xpath(".//label[@for] | .//input[@aria-label]")
        )
        vals["named_submit"] |= bool(
            form.xpath('.//button[@name] | .//input[@name and @type="submit"]')
        )
        ref = form.get("action", "").strip()
        vals["js_action_only"] |= ref.startswith(("#", "javascript:"))
        if form.get("method", "").lower() == "post":
            site = target(base, ref) if ref else dom
            if site:
                vals["same_post" if site == dom else "foreign_post"] = True
    body = " ".join(
        d.xpath(
            "//body//text()[not(ancestor::script or ancestor::style or ancestor::template)]"
        )
    )[:130000].lower()
    vals["remember_choice"] = "checkbox" in types and bool(
        re.search(r"remember|keep me|stay signed|se souvenir|記住", body)
    )
    vals["social_login_copy"] = bool(
        re.search(
            r"(continue|sign.in|log.in).{0,12}with (google|microsoft|facebook|apple|github)",
            body,
        )
    )
    vals["noscript_notice"] = bool(d.xpath("//noscript"))
    title = tokens(" ".join(d.xpath("//title/text()")))
    h1 = tokens(" ".join(d.xpath("//h1//text()"))[:1000])
    vals["consistency_title_h1"] = bool(title & h1)
    for m in d.xpath("//meta[@content]"):
        name = (m.get("property") or m.get("name") or "").lower()
        c = m.get("content", "")
        if name == "og:url":
            site = target(base, c)
            if site:
                vals["same_origin_og" if site == dom else "other_origin_og"] = True
        if name in ("og:site_name", "application-name"):
            vals["org_meta_title"] |= bool(tokens(c) & title)
            vals["org_meta_host"] |= bool(tokens(c) & tokens(dom.split(".")[0]))
    vals["icon_onsite"] = any(
        "icon" in x.get("rel", "").lower() and target(base, x.get("href", "")) == dom
        for x in d.xpath("//link[@href]")
    )
    return [float(vals[k]) for k in NAMES]
