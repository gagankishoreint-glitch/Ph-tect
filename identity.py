"""
Domain identity / brand-impersonation engine.

Deterministic (no ML) detection of the evasions lexical ML misses:
homoglyph & typosquat domains, punycode/IDN tricks, brand-in-subdomain,
userinfo (@) confusion, shortener cloaking and trusted-platform abuse.

Based on the Unicode-confusables idea (UTS #39 skeletons): normalize a
hostname to a visual "skeleton" and compare it with known brands, while
keeping the *actual* registrable domain as ground truth.
"""

import unicodedata
from urllib.parse import urlparse, unquote

# Visual confusables -> ASCII skeleton characters (subset of UTS #39 + leetspeak)
_CONFUSABLES = {
    # Cyrillic / Greek / Armenian lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o",
    "Р": "p", "С": "c", "Т": "t", "Х": "x", "ѕ": "s", "і": "i", "ј": "j",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w", "Օ": "o", "ո": "n",
    # digits / symbols used as letters
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "$": "s", "@": "a", "!": "i", "|": "l",
}

OFFICIAL_DOMAINS = {
    "paypal": {"paypal.com"}, "google": {"google.com"}, "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com"}, "amazon": {"amazon.com", "amazon.co.uk", "amazon.in"},
    "netflix": {"netflix.com"}, "facebook": {"facebook.com"}, "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"}, "chase": {"chase.com"}, "wellsfargo": {"wellsfargo.com"},
    "binance": {"binance.com"}, "coinbase": {"coinbase.com"}, "github": {"github.com"},
    "linkedin": {"linkedin.com"}, "dropbox": {"dropbox.com"}, "dhl": {"dhl.com"},
    "fedex": {"fedex.com"}, "usps": {"usps.com"}, "irs": {"irs.gov"},
    "bankofamerica": {"bankofamerica.com"}, "hsbc": {"hsbc.com"},
    "barclays": {"barclays.co.uk", "barclays.com"}, "santander": {"santander.com"},
    "steam": {"steampowered.com", "steamcommunity.com"}, "discord": {"discord.com"},
    "spotify": {"spotify.com"}, "ebay": {"ebay.com"}, "walmart": {"walmart.com"},
    "outlook": {"outlook.com", "live.com"}, "yahoo": {"yahoo.com"},
}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "s.id", "lnkd.in"}

TRUSTED_PLATFORMS = ("github.io", "gitlab.io", "s3.amazonaws.com", "storage.googleapis.com",
                     "firebaseapp.com", "web.app", "pages.dev", "vercel.app", "netlify.app",
                     "azurewebsites.net", "docs.google.com", "sites.google.com", "wixsite.com")

_TWO_LEVEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "ac.in",
                       "gov.in", "com.au", "net.au", "org.au", "co.nz", "com.br", "co.jp",
                       "com.cn", "org.cn", "co.kr", "com.sg", "com.hk", "co.za", "com.mx",
                       "com.ar", "com.tr", "com.sa", "com.eg", "com.pk", "com.bd", "com.np",
                       "co.id", "com.my", "com.ph", "com.vn", "co.th", "com.ng", "co.ke"}


def decode_idna_label(label):
    label = label or ""
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except Exception:
            return label
    return label


def skeleton(text):
    """Map a label to its visual skeleton for brand comparison."""
    text = unicodedata.normalize("NFKC", (text or "").lower())
    out = []
    for ch in text:
        out.append(_CONFUSABLES.get(ch, ch))
    skel = "".join(out)
    # collapse common multi-char visual tricks
    return skel.replace("rn", "m").replace("vv", "w")


def registrable_domain(host):
    host = (host or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last2 = ".".join(parts[-2:])
    if last2 in _TWO_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def edit_distance(a, b):
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3  # only distances <=2 matter here
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = cur
    return prev[len(b)]


def analyze_identity(url):
    """
    Returns dict with score (0-100), level, signals (list[str]),
    registrable_domain, decoded_host, skeleton_apex, brands_detected.
    """
    result = {"score": 0, "level": "ok", "signals": [], "registrable_domain": "",
              "decoded_host": "", "skeleton_apex": "", "brands_detected": [], "official_domain": False}
    if not url:
        return result
    raw = url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urlparse(unquote(raw))
    host_raw = (parsed.hostname or "").lower()
    if not host_raw:
        return result

    labels = host_raw.split(".")
    decoded_labels = [decode_idna_label(l) for l in labels]
    decoded_host = ".".join(decoded_labels)
    apex = registrable_domain(host_raw)
    apex_decoded = registrable_domain(decoded_host)
    apex_label = apex_decoded.split(".")[0] if apex_decoded else ""
    skel_apex = skeleton(apex_label)
    subdomain_labels = decoded_labels[: -(len(apex.split(".")))] if len(labels) > len(apex.split(".")) else []
    path_q = f"{parsed.path}?{parsed.query}".lower()

    result.update({"registrable_domain": apex, "decoded_host": decoded_host, "skeleton_apex": skel_apex,
                   "official_domain": any(apex in v for v in OFFICIAL_DOMAINS.values())})
    score, signals, brands = 0, result["signals"], result["brands_detected"]

    def flag(points, message, brand=None):
        nonlocal score
        score = max(score, points)
        if message not in signals:
            signals.append(message)
        if brand and brand not in brands:
            brands.append(brand)

    # --- userinfo (@) confusion: https://paypal.com@evil.com ---
    if parsed.username:
        ui = skeleton(unquote(parsed.username).lower())
        for brand, officials in OFFICIAL_DOMAINS.items():
            if brand in ui and apex not in officials:
                flag(90, f"URL userinfo pretends to be {brand} but the real host is {apex} (@ trick)", brand)
                break
        else:
            flag(45, "URL contains userinfo (@) which hides the real destination host")

    # --- punycode / IDN ---
    if any(l.startswith("xn--") for l in labels) or any(ord(c) > 127 for c in decoded_host):
        flag(55, f"Internationalized (punycode/unicode) hostname decodes to '{decoded_host}' — verify it character-by-character")

    # --- brand checks ---
    for brand, officials in OFFICIAL_DOMAINS.items():
        if apex in officials:
            continue  # genuinely the brand's domain
        if skel_apex == brand and apex_label != brand:
            flag(88, f"Lookalike domain: '{apex}' visually imitates {brand} (skeleton match)", brand)
        elif len(brand) >= 5 and edit_distance(skel_apex, brand) == 1:
            flag(78, f"Typosquat: '{apex}' is one edit away from {brand}", brand)
        elif brand in subdomain_labels or brand in skeleton(".".join(subdomain_labels)):
            flag(82, f"Brand '{brand}' appears in a subdomain but the registrable domain is '{apex}'", brand)
        elif brand in apex_label and apex_label != brand and len(apex_label) > len(brand) + 2:
            # e.g. paypal-secure-login.com, chaseonline.com style brand stuffing
            flag(62, f"Domain '{apex}' embeds brand '{brand}' but is not an official {brand} domain", brand)

    # --- shortener cloaking ---
    if host_raw in SHORTENERS or apex in SHORTENERS:
        flag(40, "URL shortener hides the real destination — expand before trusting")

    # --- trusted-platform abuse ---
    if any(decoded_host == p or decoded_host.endswith("." + p) for p in TRUSTED_PLATFORMS):
        lure_words = ("login", "signin", "verify", "password", "account", "secure", "wallet", "billing")
        brand_in_path = next((b for b in OFFICIAL_DOMAINS if b in path_q or b in skeleton(".".join(subdomain_labels))), None)
        if brand_in_path or any(w in path_q for w in lure_words):
            flag(58, "Credential-style page hosted on a free/trusted platform — the platform is real, the page owner may not be", brand_in_path)

    result["score"] = min(score, 100)
    result["level"] = ("critical" if score >= 80 else "high" if score >= 60
                       else "medium" if score >= 40 else "low" if score >= 20 else "ok")
    return result
