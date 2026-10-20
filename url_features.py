"""
URL Feature Extraction Engine for Machine Learning
Extracts lexical, structural, and network-related characteristics from URLs.
"""

import re
import math
from urllib.parse import urlparse
import ipaddress


SUSPICIOUS_TLDS = {
    'xyz', 'top', 'club', 'work', 'click', 'link', 'info',
    'online', 'site', 'website', 'tk', 'ml', 'ga', 'cf',
    'gq', 'pw', 'buzz', 'loan', 'zip', 'fit'
}

SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'update', 'account', 'banking', 'secure',
    'signin', 'security', 'wallet', 'password', 'confirm', 'auth',
    'recover', 'billing', 'support', 'service'
]

POPULAR_BRANDS = [
    'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
    'facebook', 'instagram', 'whatsapp', 'chase', 'wellsfargo', 'binance'
]


def calculate_entropy(text):
    """Calculate Shannon entropy of a string (measures randomness)"""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 3)


def is_ip_host(netloc):
    """Check if the host is an IPv4 or IPv6 literal"""
    host = netloc.split(':')[0].strip('[]')
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        return 0


def extract_url_features(url):
    """
    Extract a dictionary of numerical features from a given URL.
    Returns: dict of feature_name -> float/int
    """
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
    except ValueError:
        # Dirty real-world URLs (e.g. stray brackets) must never crash extraction.
        parsed = urlparse(url.replace('[', '%5B').replace(']', '%5D'))
    netloc = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_url = url.lower()

    # Hostname without userinfo/port
    host = (parsed.hostname or '').lower()

    # Domain parts
    domain_parts = host.split('.')
    tld = domain_parts[-1] if domain_parts else ''

    # Brand impersonation check — now skeleton-based (see identity.py):
    # catches paypa1.com / g00gle.com / unicode lookalikes and apex
    # lookalikes, not only exact brand strings buried in subdomains.
    brand_spoofed = 0
    identity_score = 0
    try:
        from identity import analyze_identity
        _identity = analyze_identity(url)
        identity_score = int(_identity["score"])
        if identity_score >= 62:
            brand_spoofed = 1
    except Exception:
        if len(domain_parts) > 2:
            registered_apex = domain_parts[-2]
            for brand in POPULAR_BRANDS:
                if brand in host and brand != registered_apex:
                    brand_spoofed = 1
                    break

    # Suspicious keywords count in URL
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full_url)

    # Digit counts
    digit_count = sum(c.isdigit() for c in full_url)
    digit_ratio = round(digit_count / max(len(full_url), 1), 3)

    features = {
        'url_length': len(url),
        'domain_length': len(host),
        'path_length': len(path),
        'count_dots': full_url.count('.'),
        'count_hyphens': host.count('-'),
        'count_underscores': full_url.count('_'),
        'count_slashes': full_url.count('/'),
        'count_question': full_url.count('?'),
        'count_equal': full_url.count('='),
        'count_at': 1 if '@' in full_url else 0,
        'count_percent': full_url.count('%'),
        'subdomain_depth': max(0, len(domain_parts) - 2),
        'is_ip': is_ip_host(host),
        'has_https': 1 if parsed.scheme == 'https' else 0,
        'digit_ratio': digit_ratio,
        'domain_entropy': calculate_entropy(host),
        'suspicious_tld': 1 if tld in SUSPICIOUS_TLDS else 0,
        'suspicious_keyword_count': kw_count,
        'brand_spoofed': brand_spoofed,
        # --- v3 real-world features (appended; order preserved for FEATURE_NAMES) ---
        'query_length': len(query),
        'path_entropy': calculate_entropy(path),
        'url_entropy': calculate_entropy(full_url),
        'host_digit_ratio': round(sum(c.isdigit() for c in host) / max(len(host), 1), 3),
        'host_vowel_ratio': round(sum(c in 'aeiou' for c in host) / max(sum(c.isalpha() for c in host), 1), 3),
        'longest_label_length': max((len(x) for x in domain_parts), default=0),
        'label_count': len(domain_parts),
        'has_punycode': 1 if 'xn--' in host else 0,
        'has_userinfo': 1 if '@' in netloc else 0,
        'is_shortener': 1 if host in {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy'} else 0,
        'trusted_platform': 1 if any(host == d or host.endswith('.' + d) for d in ('github.io', 'gitlab.io', 's3.amazonaws.com', 'storage.googleapis.com', 'firebaseapp.com', 'web.app', 'pages.dev', 'vercel.app', 'netlify.app', 'azurewebsites.net', 'docs.google.com', 'sites.google.com', 'wixsite.com')) else 0,
        'identity_score': identity_score,
        'brand_in_path': 1 if any(b in path or b in query for b in POPULAR_BRANDS) and not any(b == (domain_parts[-2] if len(domain_parts) > 1 else '') for b in POPULAR_BRANDS if b in path or b in query) else 0,
        'suspicious_extension': 1 if path.rsplit('.', 1)[-1] in {'php', 'asp', 'aspx', 'jsp', 'cgi', 'exe', 'zip', 'rar', 'scr'} and '.' in path.rsplit('/', 1)[-1] else 0,
        'double_slash_path': 1 if '//' in path else 0,
        'hex_path_ratio': round(len(re.findall(r'[0-9a-f]{12,}', path)) , 3),
    }

    return features


FEATURE_NAMES = [
    'url_length', 'domain_length', 'path_length', 'count_dots',
    'count_hyphens', 'count_underscores', 'count_slashes', 'count_question',
    'count_equal', 'count_at', 'count_percent', 'subdomain_depth',
    'is_ip', 'has_https', 'digit_ratio', 'domain_entropy',
    'suspicious_tld', 'suspicious_keyword_count', 'brand_spoofed',
    'query_length', 'path_entropy', 'url_entropy', 'host_digit_ratio',
    'host_vowel_ratio', 'longest_label_length', 'label_count', 'has_punycode',
    'has_userinfo', 'is_shortener', 'trusted_platform', 'identity_score',
    'brand_in_path', 'suspicious_extension', 'double_slash_path', 'hex_path_ratio'
]
