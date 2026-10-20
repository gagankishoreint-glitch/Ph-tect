"""
Business Email Compromise (BEC) intent engine.

BEC / payment fraud usually contains no URL and no attachment, so
keyword spam filters and URL models score it as safe. This lane scores
*intent*: payment-instruction changes, secrecy, executive impersonation,
payroll diversion and gift-card/crypto cash-out, combined with sender
identity signals (free-mail executive, display-name spoofing).
"""

import re

FREE_PROVIDERS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
                  "proton.me", "protonmail.com", "icloud.com", "gmx.com", "mail.com",
                  "yandex.com", "zoho.com", "live.com", "msn.com"}

EXEC_TITLES = ("ceo", "chief executive", "cfo", "chief financial", "president",
               "director", "managing director", "founder", "chairman", "owner")

_PATTERNS = [
    # (category, points, label, regex)
    ("payment-change", 45, "Requests a change of payment/bank details",
     r"(updated|new|changed|change of)\s+(bank|account|payment|billing|remittance)[^.]{0,40}(details|information|account|instructions)|"
     r"(bank|account)\s+(details\s+)?(have|has)\s+(been\s+)?(changed|updated)|new\s+account\s+(ending|number)|"
     r"process\s+(the\s+)?payment\s+to\s+the\s+(updated|new)\s+account"),
    ("wire-transfer", 35, "Requests a wire/bank transfer",
     r"wire\s+transfer|bank\s+transfer|transfer\s+(the\s+)?(funds|amount|payment|money)|"
     r"remit\s+(payment|funds)|swift\s*(code|transfer)|iban"),
    ("invoice-fraud", 22, "Invoice payment pressure",
     r"invoice[^.]{0,60}(overdue|outstanding|process|pay|settle)|outstanding\s+invoice|payment\s+is\s+(overdue|due)"),
    ("payroll-diversion", 40, "Payroll / direct-deposit diversion",
     r"(direct\s+deposit|payroll|salary)[^.]{0,50}(change|update|new\s+account)|change\s+my\s+(direct\s+deposit|payroll)"),
    ("giftcard-crypto", 40, "Gift-card or crypto cash-out request",
     r"gift\s*cards?|steam\s+(cards?|wallet)|google\s+play\s+cards?|itunes\s+cards?|"
     r"send\s+(bitcoin|btc|ethereum|crypto)|crypto(currency)?\s+(wallet|address|payment)"),
    ("secrecy", 28, "Secrecy / do-not-verify pressure — classic BEC isolation tactic",
     r"keep\s+(this|it)\s+(confidential|between\s+us|private|secret)|do\s+not\s+(call|contact|discuss|tell)|"
     r"in\s+a\s+meeting[^.]{0,40}(cannot|can'?t)\s+talk|handle\s+this\s+(discreetly|quietly|urgently)|"
     r"confidential\s+(acquisition|deal|matter|transaction)"),
    ("exec-ask", 25, "Executive-style urgent tasking",
     r"i\s+need\s+you\s+to\s+(process|handle|make|arrange|complete)[^.]{0,40}(payment|transfer|task|purchase)|"
     r"(are\s+you\s+)?(available|at\s+your\s+desk)[^.]{0,30}(urgent|task|quick)|quick\s+task\s+for\s+you"),
    ("urgency-finance", 16, "Financial urgency",
     r"(urgent|immediately|today|asap|right\s+away)[^.]{0,50}(payment|transfer|wire|invoice|funds)|"
     r"(payment|transfer|wire)[^.]{0,40}(urgent|immediately|today|asap)"),
    ("credential-w2", 25, "Requests sensitive employee/tax data",
     r"(w-?2|tax\s+forms?|payroll\s+records?|employee\s+(records?|data|details))[^.]{0,50}(send|forward|attach|share)"),
]


def _domain_of(address):
    m = re.search(r"@([\w.\-]+)", (address or "").lower())
    return m.group(1).strip(".>") if m else ""


def analyze_bec(sender, subject, body, reply_to=""):
    """
    Returns dict: score (0-100), level, signals [{category,label,points}],
    signal_texts [str].
    """
    text = f"{subject}\n{body}".lower()
    signals, seen_categories = [], set()

    for category, points, label, pattern in _PATTERNS:
        if re.search(pattern, text, re.IGNORECASE) and category not in seen_categories:
            signals.append({"category": category, "label": label, "points": points})
            seen_categories.add(category)

    score = sum(s["points"] for s in signals)

    # --- sender identity signals ---
    sender_domain = _domain_of(sender)
    sender_l = (sender or "").lower()
    display_l = sender_l.split("<")[0] if "<" in sender_l else sender_l
    if sender_domain in FREE_PROVIDERS:
        exec_name = next((t for t in EXEC_TITLES if t in display_l or t in (subject or "").lower()), None)
        companyish = re.search(r"\b(inc|llc|ltd|corp|group|capital|partners|bank|finance)\b", display_l)
        if exec_name or companyish:
            signals.append({"category": "exec-freemail", "points": 30,
                            "label": f"Sender presents as an executive/company but uses free mail ({sender_domain})"})
            score += 30
    if any(t in text[-400:] for t in EXEC_TITLES) and sender_domain in FREE_PROVIDERS:
        if "exec-freemail" not in {s["category"] for s in signals}:
            signals.append({"category": "exec-freemail", "points": 20,
                            "label": f"Message signs off as an executive from a free-mail account ({sender_domain})"})
            score += 20

    reply_domain = _domain_of(reply_to)
    if reply_domain and sender_domain and reply_domain != sender_domain:
        signals.append({"category": "replyto-mismatch", "points": 20,
                        "label": f"Reply-To domain ({reply_domain}) differs from sender domain ({sender_domain})"})
        score += 20

    # Compound bonus: payment + secrecy is the canonical BEC one-two punch
    cats = {s["category"] for s in signals}
    if ({"payment-change", "wire-transfer"} & cats) and "secrecy" in cats:
        signals.append({"category": "bec-compound", "points": 15,
                        "label": "Payment request combined with secrecy pressure (canonical BEC pattern)"})
        score += 15

    score = min(score, 100)
    level = ("critical" if score >= 70 else "high" if score >= 50
             else "medium" if score >= 30 else "low")
    return {
        "score": score, "level": level, "signals": signals,
        "signal_texts": [s["label"] for s in signals],
    }
