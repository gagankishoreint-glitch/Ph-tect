# Security Policy & Acceptable Use

Ph-tect is a **defensive** phishing-triage tool for blue teams. This document is
the contract that keeps it that way — for users, for contributors, and for anyone
who reviews the code.

- [What this project is (and is not)](#what-this-project-is-and-is-not)
- [No offensive capability — enforced, not promised](#no-offensive-capability--enforced-not-promised)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [Our security model](#our-security-model)
- [Deployment hardening checklist](#deployment-hardening-checklist)
- [Data handling](#data-handling)
- [Acceptable use](#acceptable-use)

---

## What this project is (and is not)

Ph-tect **is**: an analysis and response tool. It reads attacker infrastructure
(email, headers, URLs, attachments, QR codes, page DOM), explains its reasoning
with stable evidence codes, and turns a verdict into containment artifacts
(DNS sinkhole, `/etc/hosts`, Suricata, Sigma, YARA, browser `declarativeNetRequest`
rules, STIX 2.1) and a case file a human can act on.

Ph-tect **is not**: an attack tool. It contains no exploit code, no phishing kit,
no page cloner, no credential capture, no C2 client, no proxy/relay/anonymity
service, and no ability to interact with a target beyond a single read-only HTTP
request.

## No offensive capability — enforced, not promised

The Blue-team promise is a **test**, not a slogan:

```
pytest tests/test_no_offensive_capability.py
```

That suite fails the build if first-party code ever contains a reverse/bind
shell, keylogger, credential stealer, `os.system`/`shell=True` invocation, or a
POST carrying a password. It also asserts that the training simulation page
cannot transmit anything, and that this policy text has not been deleted from
`SECURITY.md`/`README.md`.

Two behavioural invariants back it up in code:

1. **Read-only interaction.** The detonator fetches a URL and inspects the bytes.
   It never submits a form, never POSTs credentials, and never stores a request
   body captured from a live third-party page (`security_utils.py`).
2. **Labelled simulations only.** `/demo/fake-login` is a non-functional page
   with a permanent banner, `X-Robots-Tag: noindex`, `Cache-Control: no-store`,
   and `PH_DEMO_MODE=0` to switch it off entirely.

If a pull request needs to break either invariant, the answer is no. Detection of
credential harvesting requires *observing* a password field, never *using* one.

## Reporting a vulnerability

Email **security@[maintainer-domain]** or open a private GitHub security advisory
("Report a vulnerability" on the repository Security tab). Please do not open a
public issue for an exploitable bug.

Include: affected version/commit, a minimal reproduction, and impact. We aim to:

| Stage | Target |
|---|---|
| Acknowledge report | 3 business days |
| Triage + severity (CVSS) | 7 days |
| Fix for HIGH/CRITICAL | 30 days |
| Public advisory + credit | after fix ships |

**Supported versions:** the latest release on `main` and the current development
branch. This is a course/portfolio project maintained by two people — there are
no LTS branches, so always run the newest commit before reporting.

## Our security model

A phishing scanner fetches attacker-controlled URLs, which makes SSRF the
scanner's own biggest risk. Current controls (all covered by tests):

| Risk | Control | Where |
|---|---|---|
| SSRF to internal/metadata addresses | resolve-then-check with `ip.is_global`; ports 80/443 only; redirects re-validated per hop | `security_utils.py` |
| SSRF via DNS rebinding | validated host is what is fetched; no client-side redirect following | `security_utils.py` |
| Amplification / abuse | per-route rate limits + global limiter (Redis-capable) | `app.py` |
| Victim data leaking to third parties | URLs are query-stripped before VirusTotal / Safe Browsing; opt-in `PH_SHARE_FULL_URLS=1` | `api_integrations.py` |
| Malicious file analysis | magic-byte sniffing, 10 MB cap, zip-bomb guards, member caps | `attachment_analyzer.py` |
| Injected indicators in generated defenses | strict hostname allowlist + IDNA normalisation; invalid indicators are **rejected and reported**, never escaped into a rule | `prevention_tools.py` |
| XSS in the dashboard | all attacker-controlled strings escaped; extension UI uses `textContent` in a closed Shadow DOM | `static/js/app.js`, `browser-extension/guard_ui.js` |
| Information disclosure in errors | opaque 500s with a correlation id; the exception is logged, not returned | `app.py` |
| Debugger exposure | `FLASK_DEBUG` must be set explicitly; binds `127.0.0.1` unless told otherwise | `app.py` |
| Path traversal in cases/shares | id regex + `realpath` containment check | `cases.py`, `share_report.py` |

## Deployment hardening checklist

- [ ] `PH_TRUST_PROXY=1` **only** behind a proxy you control (Render/Heroku/nginx) — otherwise every user shares one rate-limit bucket.
- [ ] `PH_LIMITER_STORAGE=redis://…` if you run more than one worker.
- [ ] Never set `FLASK_DEBUG=1` on a reachable host.
- [ ] `PH_DEMO_MODE=0` on any domain that matters (removes the simulation pages).
- [ ] Do **not** set `PH_ALLOW_PRIVATE_URLS=1` outside local development.
- [ ] Serve over HTTPS; HSTS is applied automatically when the request is secure.
- [ ] Prefer `PH_CASE_DIR`/`PH_HISTORY_FILE` on a volume you control; both contain victim-derived data.
- [ ] Set `PH_QUALITY_FLOOR` (default `0.80`) and watch `/api/quality` — a falling agreement rate means retrain before trusting verdicts.

## Data handling

| Data | Stored? | Where | Retention |
|---|---|---|---|
| Email body / subject | No (metadata only) | — | — |
| Page text / DOM | No | — | — |
| Scan metadata (target, score, level, evidence codes) | Yes, per anonymous visitor cookie | `scan_history.json` | 500 most recent scans |
| Case files (`/api/cases`) | Yes | `PH_CASE_DIR` | `PH_CASE_TTL_DAYS` (30) |
| Shared reports | Yes, public capability URL | `/tmp/shared_reports` | 7 days |
| Analyst corrections | Yes | `feedback_corrections.jsonl` | until retrain pipeline consumes them |

`/api/extension/*` stores nothing by design: it receives one opened message or
one page's link list, returns a verdict, and writes no history entry (`stored:
false` in every response).

## Acceptable use

Use Ph-tect only on data and infrastructure you own or are authorised to
investigate. It is a defensive instrument: analysing a lure that was sent to you
is fine; using it to probe hosts outside your scope is not.

Contributions that add offensive capability, anonymity services, or any form of
credential interception will be closed without discussion. This is the one rule
of the project that is not open for debate.
