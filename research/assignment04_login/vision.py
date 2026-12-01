"""Offline login-screen measurements and a score for a screenshot with optional observed origin."""

import csv, io, math, os, re, subprocess, unicodedata
from PIL import Image, ImageOps
import numpy as np
from research.full_model_v2.features import visual_features, FEATURES
from research.full_model_v2.prepare import image_hash

TOKEN = re.compile(r"[a-z0-9]+")
STRONG = re.compile(
    r"\b(?:sign\s?in|log\s?in|log\s?on|password|passcode|one.time code|username|anmelden|connexion|contrase.a|entrar|iniciar sesi.n|senha|mot de passe)\b|登入|登錄|パスワード",
    re.I,
)
WEAK = re.compile(
    r"\b(?:account|email|credential|authenticate|verification|continue with)\b", re.I
)
GENERIC = set(
    "account accounts login sign secure security internet app online technology services service software digital open mobile public network home cloud access email support client group portal system bank page site privacy central international common data limited account global login federal credit union".split()
)
IDENTITY_NAMES = [
    "site_token_visible",
    "site_token_prominent",
    "site_token_in_domain_text",
    "brand_claim_own_origin",
    "brand_claim_other_origin",
    "prominent_other_brand",
    "explicit_unrelated_domain",
    "host_depth",
    "host_digit_fraction",
    "host_hyphen_fraction",
    "host_log_length",
    "host_is_ip",
    "host_is_idn",
]


def fold(x):
    return "".join(
        c
        for c in unicodedata.normalize("NFKD", x.lower())
        if not unicodedata.combining(c)
    )


def measure(b):
    im = ImageOps.exif_transpose(Image.open(io.BytesIO(b))).convert("RGB")
    w, h = im.size
    # Work from the visible top viewport for long screenshots. Do not stretch full-page captures into the login form.
    im = im.crop((0, 0, w, min(h, round(w * 1.15))))
    ocr_image = im.copy()
    ocr_image.thumbnail((1100, 1250))
    buf = io.BytesIO()
    ocr_image.save(buf, format="PNG")
    env = dict(os.environ, OMP_THREAD_LIMIT="1")
    cmd = ["tesseract", "stdin", "stdout", "--psm", "11", "-l", "eng", "tsv"]
    result = subprocess.run(
        cmd, input=buf.getvalue(), capture_output=True, check=True, timeout=22, env=env
    )
    words = []
    for r in csv.DictReader(
        io.StringIO(result.stdout.decode(errors="replace")), delimiter="\t"
    ):
        if (
            r.get("level") == "5"
            and r.get("text", "").strip()
            and float(r["conf"]) >= 30
        ):
            words.append(
                [
                    r["text"].strip(),
                    float(r["top"]) / ocr_image.height,
                    float(r["height"]) / ocr_image.height,
                ]
            )
    gray = (
        np.asarray(im.convert("L").resize((96, 72), Image.Resampling.BILINEAR), float)
        / 255
    )
    dy, dx = np.gradient(gray)
    ix = np.abs(dx) > 0.045
    iy = np.abs(dy) > 0.045
    gx = []
    names = []
    for key, arr in [
        ("tonal_std", gray),
        ("horizontal_edges", iy),
        ("vertical_edges", ix),
    ]:
        for i in range(4):
            for j in range(4):
                sub = arr[i * 18 : (i + 1) * 18, j * 24 : (j + 1) * 24]
                gx.append(float(sub.std() if key == "tonal_std" else sub.mean()))
                names.append(f"{key}_{i}_{j}")
    text = fold(" ".join(v[0] for v in words))
    strong = bool(STRONG.search(text))
    weak = bool(WEAK.search(text))
    v = visual_features(b)
    return dict(
        visual=[v[k] for k in FEATURES["visual"]],
        layout=gx,
        words=words,
        strong=strong,
        weak=weak,
        dhash=image_hash(b),
    )


def make_directory(rows):
    entities = []
    for name, info in rows:
        owner = info.get("domain", "").lower().strip(".")
        if not owner:
            continue
        roots = {
            owner,
            *[
                d.lower().strip(".")
                for d in info.get("additional-domains", [])
                if isinstance(d, str)
            ],
        }
        nm = " ".join(TOKEN.findall(fold(name)))
        if len(nm) < 4 or nm in GENERIC:
            continue
        entities.append((nm, roots))
    return entities


def origin_features(domain, host, words, directory):
    simple = lambda s: " ".join(TOKEN.findall(fold(s)))
    text = " " + simple(" ".join(x[0] for x in words)) + " "
    top = (
        " " + simple(" ".join(x[0] for x in words if x[1] < 0.46 or x[2] > 0.038)) + " "
    )
    # A subdomain hosting other parties must not inherit the identity of the parent solely through membership.
    exact = lambda d: (
        host == d
        or host == "www." + d
        or (
            host.endswith("." + d)
            and host.split(".", 1)[0]
            in {
                "accounts",
                "account",
                "auth",
                "id",
                "login",
                "sso",
                "signin",
                "identity",
                "secure",
                "passport",
            }
        )
    )
    site = domain.split(".")[0]
    token = simple(site)
    ok = len(token) >= 4 and token not in GENERIC and not token.isdigit()
    own = other = salient = False
    for name, domains in directory:
        term = " " + name + " "
        if term not in text:
            continue
        if any(exact(d) for d in domains):
            own = True
        else:
            other = True
            if term in top:
                salient = True
    wordtext = " ".join(x[0] for x in words).lower()
    domain_refs = re.findall(
        r"(?<![@\w.-])([a-z0-9][-a-z0-9]+\.(?:com|org|net|edu|gov|io|co|us))\b",
        wordtext,
    )
    depth = max(0, len(host.split(".")) - len(domain.split(".")))
    return [
        int(ok and " " + token + " " in text),
        int(ok and " " + token + " " in top),
        int(domain in domain_refs),
        int(own),
        int(other),
        int(salient),
        int(any(r != domain and not domain.endswith("." + r) for r in domain_refs)),
        min(4, depth),
        sum(c.isdigit() for c in host) / max(1, len(host)),
        host.count("-") / max(1, len(host)),
        math.log1p(len(host)),
        int(bool(re.fullmatch(r"[\d.:]+", host))),
        int("xn--" in host),
    ]
