"""
Enforce the project's core promise: Ph-tect is a blue-team tool with no
offensive capability.

This is not theatre. A phishing *detector* is one careless contribution away
from shipping a phishing *kit* — a page cloner here, a credential POST there —
and a single such commit would change what the whole repository is, legally and
ethically. So the invariant is a test:

1. no exploit/credential-capture/remote-control primitives in first-party code,
2. no shell invocation built from user input,
3. the demo simulation stays non-functional (it must not transmit anything),
4. the policy is written down in SECURITY.md and README.md and cannot silently
   be deleted.

Run with: ``pytest tests/test_no_offensive_capability.py``
"""

import os
import re

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# First-party source only; vendored envs and tests are excluded.
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "data", "build", "dist",
             "node_modules", "docs", "screenshots"}
SKIP_FILES = {"test_no_offensive_capability.py"}

# High-signal capability markers. Each would be a deliberate design decision,
# never an accident, so false positives here are cheap and worth the check.
BANNED = {
    "reverse shell": r"reverse[ _-]shell",
    "bind shell": r"bind[ _-]shell",
    "meterpreter": r"meterpreter",
    "cobalt strike": r"cobalt[ _-]?strike",
    "msfvenom": r"msfvenom",
    "keylogger": r"keylog(ger|ging)",
    # Capture-to-a-sink phrasing only: a defensive warning ("this site may steal
    # passwords") must not trip the check, an exfiltration path must.
    "password stealer": r"(harvest|dump|steal)(ed|ing)?\s+(the\s+)?(user'?s?\s+)?(passwords?|credentials?)\s+(to|into|over|via)\b",
    "credential POST": r"post\s*\(\s*[^)]*password",
    "shell invocation": r"os\.system\s*\(|shell\s*=\s*True",
    "raw socket exfil": r"socket\.socket\s*\([^)]*\)\s*\.connect\s*\(\s*\(",
}


def _first_party_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name in SKIP_FILES:
                continue
            if not name.endswith((".py", ".js", ".html", ".sh")):
                continue
            if name.endswith((".min.js",)):
                continue
            yield os.path.join(base, name)


@pytest.mark.parametrize("label,pattern", sorted(BANNED.items()))
def test_no_offensive_primitive_in_source(label, pattern):
    regex = re.compile(pattern, re.IGNORECASE)
    hits = []
    for path in _first_party_files():
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    if regex.search(line):
                        hits.append(f"{os.path.relpath(path, ROOT)}:{lineno}: {line.strip()[:120]}")
        except OSError:
            continue
    assert not hits, f"offensive primitive ({label}) found:\n" + "\n".join(hits[:10])


def test_demo_login_page_cannot_transmit_data():
    """The simulation must stay inert: no action, no fetch, no storage."""
    with open(os.path.join(ROOT, "templates", "demo_login.html"), encoding="utf-8") as fh:
        html = fh.read()
    assert "preventDefault" in html
    assert not re.search(r"fetch\s*\(", html)
    assert not re.search(r"localStorage|sessionStorage", html)
    assert "NOT PayPal" in html or "SIMULATION" in html
    assert 'method="get"' in html.lower() or 'type="button"' in html.lower()


def test_policy_is_written_down():
    with open(os.path.join(ROOT, "SECURITY.md"), encoding="utf-8") as fh:
        security = fh.read().lower()
    assert "no offensive capability" in security
    assert "never submits" in security or "never submit" in security
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
        readme = fh.read().lower()
    assert "no offensive capability" in readme


def test_no_third_party_url_submission_by_default():
    """Victim URLs must not reach VirusTotal/Safe Browsing with query strings."""
    with open(os.path.join(ROOT, "api_integrations.py"), encoding="utf-8") as fh:
        source = fh.read()
    assert "_third_party_url(" in source
    assert source.count("_third_party_url(url)") >= 3
    with open(os.path.join(ROOT, "security_utils.py"), encoding="utf-8") as fh:
        assert "redact_url_for_third_party" in fh.read()
