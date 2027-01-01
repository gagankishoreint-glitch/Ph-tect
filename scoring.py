"""
Verdict fusion — the single source of truth for every 0-100 score in Ph-tect.

Why this module exists
----------------------
Before v4 the same URL was scored five different ways (``/analyze-url``,
``/quick-url-check``, ``/bulk-url-check``, the extension link verdict and the
email link lane), each re-implementing ``max(identity, ml * k)`` with its own
constant. The same URL could show 68 in the extension and 74 on the dashboard,
which is indefensible for a triage tool: an analyst cannot cite a number that
moves depending on which tab they opened.

Every surface now calls :func:`fuse_url`. A score is always accompanied by an
``evidence`` list of stable, machine-readable codes (plus weight and human
text), so a verdict can be *reviewed*, false positives can be counted per code,
and detection content can be regenerated from the same evidence.

Design rules
------------
* **Deterministic.** No network, no clock, no randomness — same input, same
  output. Network probes are ``signals`` the caller has already measured.
* **Explainable.** Score == max(evidence weights), capped at 100. Nothing is
  added invisibly, so ``score`` can always be reconstructed from ``evidence``.
* **Conservative.** ML is *discounted* (0.9 / 0.6) because URL-string models
  over-fire on long legitimate hostnames; the deterministic identity engine is
  trusted at face value.
"""

from identity import analyze_identity

# --------------------------------------------------------------------------
# Evidence registry. Adding a detector means adding a code here — never a
# bare ``score += 15`` somewhere in a route handler.
# --------------------------------------------------------------------------
EVIDENCE = {
    # Deterministic identity / brand impersonation (identity.py signals)
    "IDENTITY": (None, "identity", "Brand-impersonation or homoglyph indicators"),
    # Learned signals
    "ML_URL": (None, "ml", "URL machine-learning model"),
    # Structural red flags measured by callers
    "NO_TLS": (20, "transport", "No valid TLS certificate on port 443"),
    "HTTP_PASSWORD": (70, "transport", "Password requested over unencrypted HTTP"),
    "NON_PUBLIC_TARGET": (65, "network", "Target is a non-public address or unusual port"),
    "CROSS_DOMAIN_FORM": (75, "identity", "Password form posts to a different domain"),
    "BRAND_ON_WRONG_DOMAIN": (85, "identity", "Brand branding + password form on a non-official domain"),
    "TEXT_HREF_MISMATCH": (75, "identity", "Link text shows one domain, href goes to another"),
    "THREAT_FEED_HIT": (90, "intel", "Listed in a live threat feed / blocklist"),
    "SHORTENER": (40, "structure", "URL shortener hides the destination"),
}

LEVEL_BANDS = ((80, "CRITICAL"), (60, "HIGH RISK"), (40, "MEDIUM"), (20, "LOW"), (0, "SAFE"))


def level_for(score):
    """Canonical risk label for a 0-100 score."""
    score = max(0, min(int(score or 0), 100))
    for floor, label in LEVEL_BANDS:
        if score >= floor:
            return label
    return "SAFE"


def action_for(score):
    """Canonical enforcement action for a 0-100 score (browser + exports)."""
    if score >= 80:
        return "block"
    return "warn" if score >= 50 else "allow"


def _ev(code, weight, detail=None):
    base = EVIDENCE.get(code, (weight, "other", code))
    return {
        "code": code,
        "weight": int(weight if weight is not None else (base[0] or 0)),
        "category": base[1],
        "detail": detail or base[2],
    }


def fuse_url(url, identity=None, ml_prob=0, ml_factors=None, signals=None,
             textual_signals=None):
    """
    Fuse every available URL signal into one verdict.

    Parameters
    ----------
    url : str
    identity : dict | None
        Result of ``identity.analyze_identity`` (computed here when omitted).
    ml_prob : int
        URL-model phishing probability 0-100.
    ml_factors : list[str]
        Human-readable factors from the model (first two are surfaced).
    signals : dict | None
        Already-measured structural flags, keyed by evidence code. ``True``
        uses the code's default weight; an ``int`` overrides it; a string is
        used as the detail text (``{"NO_TLS": "Certificate expired"}``).
    textual_signals : list[dict] | None
        Pre-built evidence dicts (used when a caller adds its own codes).
    """
    url = (url or "").strip()
    identity = identity if isinstance(identity, dict) else analyze_identity(url)
    ml_prob = max(0, min(int(ml_prob or 0), 100))

    evidence, reasons = [], []
    identity_score = int(identity.get("score") or 0)
    if identity_score:
        for signal in (identity.get("signals") or [])[:3]:
            evidence.append(_ev("IDENTITY", identity_score, signal))
            reasons.append(signal)

    # ML is discounted: string-only models over-fire on long legitimate hosts.
    if ml_prob >= 60:
        ml_weight = round(ml_prob * 0.9)
    elif ml_prob >= 40:
        ml_weight = round(ml_prob * 0.6)
    else:
        ml_weight = 0
    if ml_weight:
        evidence.append(_ev("ML_URL", ml_weight, f"URL model: {ml_prob}% phishing probability"))
        for factor in (ml_factors or [])[:2]:
            reasons.append(factor)

    for code, value in (signals or {}).items():
        if not value:
            continue
        weight = EVIDENCE.get(code, (None,))[0] or 0
        detail = value if isinstance(value, str) else None
        if isinstance(value, int) and not isinstance(value, bool):
            weight = value
        evidence.append(_ev(code, weight, detail))

    for item in (textual_signals or []):
        if isinstance(item, dict) and item.get("code"):
            evidence.append(_ev(item["code"], item.get("weight"), item.get("detail")))

    score = min(max([e["weight"] for e in evidence], default=0), 100)
    # A signal explaining *why* always reaches the analyst, deduplicated.
    for entry in sorted(evidence, key=lambda e: -e["weight"]):
        if entry["detail"] and entry["detail"] not in reasons:
            reasons.append(entry["detail"])

    return {
        "url": url,
        "score": score,
        "level": level_for(score),
        "action": action_for(score),
        "ml_probability": ml_prob,
        "identity_score": identity_score,
        "identity": identity,
        "evidence": sorted(evidence, key=lambda e: -e["weight"]),
        "reasons": list(dict.fromkeys(reasons))[:8],
    }


def explain(verdict):
    """Rebuild the arithmetic behind a verdict (used by the case file + UI)."""
    if not isinstance(verdict, dict):
        return ""
    parts = [f"{e['code']}={e['weight']}" for e in verdict.get("evidence", [])]
    total = ", ".join(parts) if parts else "no positive evidence"
    return f"score {verdict.get('score', 0)} = max({total})"
