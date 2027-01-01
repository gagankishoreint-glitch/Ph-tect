"""
Quality metrics — closing the feedback loop.

The old ``/feedback`` endpoint stored analyst corrections and nothing ever read
them again, so the project could not answer the only question that proves a
detector works: *how often is it wrong?*

This module turns stored corrections plus scan history into honest,
reproducible numbers:

* **labelled corrections** — how many analysts disagreed with a verdict,
* **agreement rate** — re-runs the email model over every stored correction and
  compares it with the human label (a drift alarm: if agreement falls below
  ``PH_QUALITY_FLOOR`` the model needs retraining),
* **verdict mix** — distribution of levels/scores from history,
* **evidence frequency** — which evidence codes fire most, i.e. which detectors
  are doing the work and which are dead weight.

Nothing here needs the network, so it can run inside CI and gate a release.
"""

import json
import os
from collections import Counter

from ml_model import FEEDBACK_PATH


def _positive_label(value):
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "phishing", "malicious"}
    return bool(value)


def read_corrections(path=None, limit=5000):
    """Read stored analyst corrections (newest N lines, tolerant of bad rows)."""
    path = path or FEEDBACK_PATH
    if not path or not os.path.exists(path):
        return []
    rows = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        return []
    return rows[-limit:]


def summarise(email_model=None, corrections=None, history=None):
    """Build the quality report. ``email_model`` may be None to skip agreement."""
    corrections = corrections if corrections is not None else read_corrections()
    history = history if history is not None else []

    phish = sum(1 for c in corrections if _positive_label(c.get("is_phishing")))
    ham = len(corrections) - phish

    labelled = [c for c in corrections
                if c.get("subject") is not None or c.get("body") is not None]
    agreement = None
    disagreements = []
    if email_model is not None and labelled:
        agree = 0
        for row in labelled:
            try:
                prob, _conf = email_model.predict(row.get("subject", ""), row.get("body", ""))
            except Exception:
                continue
            predicted = prob >= 50
            truth = _positive_label(row.get("is_phishing"))
            if predicted == truth:
                agree += 1
            elif len(disagreements) < 10:
                disagreements.append({
                    "subject": str(row.get("subject", ""))[:120],
                    "analyst_said": "phishing" if truth else "legitimate",
                    "model_probability": prob,
                })
        agreement = round(agree / len(labelled), 4)

    levels = Counter((s.get("risk_level") or "unknown").lower() for s in history)
    evidence = Counter()
    for scan in history:
        for code in scan.get("evidence_codes") or []:
            evidence[str(code)] += 1

    floor = float(os.environ.get("PH_QUALITY_FLOOR", "0.80"))
    verdict = "unknown"
    if agreement is not None:
        verdict = "ok" if agreement >= floor else "retrain"
    return {
        "corrections": {
            "total": len(corrections),
            "analyst_said_phishing": phish,
            "analyst_said_legitimate": ham,
            "sample": corrections[-5:],
        },
        "agreement": {
            "rate": agreement,
            "floor": floor,
            "verdict": verdict,
            "labelled": len(labelled),
            "disagreements": disagreements,
        },
        "history": {
            "scans": len(history),
            "by_level": dict(levels),
        },
        "evidence_frequency": dict(evidence.most_common(15)),
        "note": (
            "Agreement is model-vs-analyst on stored corrections, not field "
            "precision. Needs labelled corrections to be meaningful."),
    }
