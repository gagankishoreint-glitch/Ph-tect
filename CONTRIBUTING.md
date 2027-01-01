# Contributing to Ph-tect

Thanks for helping defenders. This is a small, opinionated codebase — please read
this before opening a pull request.

## The one rule

Ph-tect is a **blue-team tool with no offensive capability** (`SECURITY.md`). No
exploit code, no phishing kit, no page cloner, no credential capture, no proxy or
anonymity service. `tests/test_no_offensive_capability.py` enforces this and will
fail your build. PRs that break it are closed without discussion.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q                                   # 109 Python tests, offline
node --test browser-extension/tests/*.test.js        # 6 extension tests
ruff check .                                # correctness lint (narrow ruleset)
```

Everything must pass offline. If your test needs the network, it belongs in a
fixture, not in CI.

## Definition of done

A change is done when **all five** are true:

1. **Behaviour** — the change does what the issue says, for the reason stated.
2. **Evidence** — a new detector emits a code in `scoring.EVIDENCE`; a changed
   verdict still equals `max(evidence weights)`.
3. **Test** — a test fails before your change and passes after it. Bugs get a
   regression test in the same PR.
4. **Artifact safety** — anything that can generate an indicator (exports, rules,
   cases) is run through `PreventionExporter.sanitize_indicators`;
   `test_generators_reject_hostile_indicators` covers it.
5. **Docs** — `README.md` (if user-facing) and `docs/ARCHITECTURE.md` (if the
   scoring path changed) are updated in the same commit.

## Style

- Match the surrounding code; `ruff check .` is deliberately narrow (correctness
  only), so read the file before you reformat it.
- Comments explain **why**, not what. A comment that restates the code will be
  removed.
- No new dependency without a one-line justification in the PR description.
- Keep `app.py` as routes + wiring. Scoring lives in `scoring.py`, storage in
  `cases.py`/`history_feeds.py`, artifact generation in `prevention_tools.py`.

## Commit messages

```
area: imperative summary (≤72 chars)

Why this exists, what it changes, and the metric/test that proves it.
```

`area` is one of: `scoring`, `api`, `ui`, `extension`, `detection`, `cases`,
`quality`, `security`, `docs`, `ci`, `ml`.

## Reporting bugs

Use the issue template. Include: what you expected, what happened, the `ref` value
from the JSON error response (it matches the server log line), and your commit.
Security issues go through the private channel in `SECURITY.md` — never a public
issue.
