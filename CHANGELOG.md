# Changelog

All notable changes to Ph-tect. Format follows Keep a Changelog; versions are
`MAJOR.MINOR.PATCH` per the surface that changed (API + dashboard move together).

## [4.0.0] — 2027-01-01

**Theme:** trust in the number. The project stops being a collection of scanners
and becomes a blue-team triage tool: one verdict engine, evidence you can cite,
a case per incident, detection content in the formats defenders deploy, and a
feedback loop that can say "retrain".

### Added
- `scoring.py` — single fusion engine. Score is `max(evidence weights)`, capped
  at 100, with stable evidence codes (`IDENTITY`, `ML_URL`, `NO_TLS`,
  `HTTP_PASSWORD`, `CROSS_DOMAIN_FORM`, `BRAND_ON_WRONG_DOMAIN`,
  `TEXT_HREF_MISMATCH`, `THREAT_FEED_HIT`, `SHORTENER`, `NON_PUBLIC_TARGET`).
  `explain()` reconstructs the arithmetic for a ticket.
- `cases.py` + `/api/cases`, `/api/cases/<id>`, `/api/cases/<id>/action` —
  incident lifecycle with IOCs, containment actions, analyst log, TTL pruning
  and a `ph-tect.case/1` archive bundle.
- `quality.py` + `/api/quality` — model/analyst agreement (with `retrain` verdict
  against `PH_QUALITY_FLOOR`), verdict mix, evidence-code frequency.
- Sigma 2 (`/export/sigma-rules`) and YARA (`/export/yara-rules`) generation
  alongside Suricata/DNS/hosts/iptables/DNR/STIX.
- `/api/capabilities` — machine-readable manifest (surfaces, exports, evidence
  codes, limits). Includes `offensive_capability: false`.
- `PreventionExporter.sanitize_indicators()` — strict hostname/IP validation with
  IDNA normalisation; invalid candidates are returned as `rejected` and surfaced
  as `X-Ph-Tect-Rejected` on every export.
- SOC tab in the dashboard: case list, quality panel, one-click detection-content
  export per format.
- `tests/test_blue_team.py` (43 tests) and
  `tests/test_no_offensive_capability.py` (enforced capability policy).
- `SECURITY.md`, `CONTRIBUTING.md`, `ROADMAP_v2.md`, `docs/ARCHITECTURE.md`,
  `pyproject.toml` (pytest/ruff/coverage config), this changelog.
- CI: lint job, Python 3.11+3.12 matrix with coverage artifacts, extension (node)
  job, blue-team contract job, advisory dependency audit.

### Changed
- Every URL surface (`/analyze-url`, `/quick-url-check`, `/bulk-url-check`,
  extension link/page/email checks, links inside emails) now returns the same
  score for the same URL, plus `evidence[]` and `level`/`action`.
- `/quick-url-check` reports `level` and `action` derived from the shared bands.
- All eight export routes share one code path and report indicator/rejected
  counts; empty input produces an explicit "no valid indicators" artifact instead
  of a plausible-looking empty rule set.
- `ScanHistory.add_scan` persists `evidence_codes` so quality metrics are real.
- Internal errors return an opaque message + `ref`; the traceback goes to the log.
- Werkzeug HTTP errors raised inside a view (413/405) are returned as JSON with
  their real status instead of a flattened 500.
- Dashboard/README version language: v4 "blue-team edition".

### Fixed
- **Indicator injection:** attacker-controlled strings could break out of
  Suricata rules, `/etc/hosts` lines and STIX patterns (verified with hostile
  inputs; now rejected).
- **SSRF via CGNAT range:** `100.64.0.0/10` (also Tailscale) was treated as
  public; the guard now requires `ip.is_global`.
- **Debugger exposure:** `python app.py` bound the Werkzeug debugger to `0.0.0.0`;
  it now requires `FLASK_DEBUG=1` and otherwise binds `127.0.0.1`.
- **Rate-limit collapse behind a proxy:** `PH_TRUST_PROXY=1` (with `ProxyFix`)
  now opts into forwarded client IPs; the default was every user sharing one
  bucket.
- **Victim data to third parties:** VirusTotal/Safe Browsing received full URLs
  including query strings; now query-stripped unless `PH_SHARE_FULL_URLS=1`.
- **Predictable share links:** share ids came from `sha256(content+timestamp)`;
  now `secrets.token_hex(16)`, with expired-report sweeping.
- **Unsafe raw fetches:** `check_live_url_safety` used `requests.head` directly
  (SSRF TOCTOU, divergent networking); it now uses `security_utils.safe_fetch_head`.
- Leftover "ADD THESE ROUTES to app.py" scaffolding comments removed.
- Dead `screenshots/*.png.png` files (1.3 MB, referenced nowhere) removed.

### Removed
- Nothing user-facing. `/ext/*` never existed; `/demo/*` remains but is now
  `noindex`, `no-store`, clearly labelled, and disableable with `PH_DEMO_MODE=0`.

## [3.0.0]

Webmail + page sentinel extension, demo pages, narrated walkthrough, merged
email/URL ML models with leakage-resistant evaluation. See `AUDIT_AND_ROADMAP.md`.
