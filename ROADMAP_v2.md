# Ph-tect — Blue-Team Roadmap v2

> Replacement for `AUDIT_AND_ROADMAP.md` §7, which was a feature wish-list.
> Every item below states **what ships**, **how it is proved**, and **the number
> it moves**. If an item has no artifact and no metric, it does not belong here.

Product sentence:

> **Ph-tect is phishing triage for defenders: detection → evidence → containment →
> detection content, with no offensive capability.**

Three audiences, one loop: an analyst (triage), a SOC engineer (rules), a manager
(proof it works).

---

## Where we are (v4, this release)

| Capability | Shipped | Proof |
|---|---|---|
| One verdict engine across every surface | `scoring.py`, evidence codes | `test_verdict_is_identical_across_surfaces` |
| Incident lifecycle | `/api/cases` + SOC tab | `test_case_lifecycle` |
| Detection content: Sigma, YARA, Suricata, DNS, hosts, iptables, DNR, STIX | `/export/*` (8 formats) | `test_sigma_export_is_valid_yaml`, `test_generators_reject_hostile_indicators` |
| Feedback loop closure | `/api/quality` (agreement + evidence frequency) | `test_quality_flags_retrain_when_model_disagrees` |
| Artifact-injection defence | `sanitize_indicators` + `X-Ph-Tect-Rejected` | `test_export_reports_rejected_count` |
| Privacy: no victim URL to third parties | `redact_url_for_third_party` | `test_third_party_redaction_strips_victim_data` |
| No offensive capability, enforced | policy + tests | `tests/test_no_offensive_capability.py` |

---

## Phase 1 — Make the numbers trustworthy (highest value, ~2 weeks)

**1.1 Labelled triage corpus + scored benchmark page**
- *Ship:* `benchmark/` with ~300 real lure/legit pairs (hashes only where content
  is sensitive), `python -m benchmark` → JSON + a generated table for the README.
- *Prove:* CI fails if hit-rate drops more than 2 points vs the committed baseline.
- *Metric:* phishing recall / legitimate false-positive rate, per surface.

**1.2 Per-code precision**
- *Ship:* `/api/quality` extended with per-evidence-code precision (needs 1.1 labels).
- *Prove:* a code that never fires alone is flagged for deletion automatically.
- *Metric:* number of evidence codes with <1% precision (target: 0).

**1.3 Retrain gate**
- *Ship:* `make retrain` → trains, evaluates on the frozen benchmark, writes the
  model card **only** if every floor passes.
- *Prove:* `tests/test_model_regression.py` runs a 200-sample hold-out.
- *Metric:* drift between shipped model and model card (target: 0).

## Phase 2 — Detection content depth (~3 weeks)

**2.1 Sigma rules with behaviour, not just indicators**
- *Ship:* rules for the *techniques* we detect — AiTM reverse proxy (brand assets
  served from a mismatched apex), credential-harvesting page template reuse
  (asset hashes), lookalike-domain registration patterns.
- *Prove:* `sigma check` in CI (schema validation) + a mapping table technique → rule id.
- *Metric:* ATT&CK techniques covered (target ≥6).

**2.2 YARA for the attachment chain**
- *Ship:* rules emitted from real case attachments (PDF/Office QR-bearing
  documents), not only indicator strings.
- *Prove:* a fixture pack that must match, plus a clean-corpus false-positive run.
- *Metric:* FP rate on a 1,000-file clean corpus (target 0).

**2.3 MISP + SIEM push**
- *Ship:* MISP event export, ECS-shaped JSON, Splunk HEC and a generic webhook
  (the alerting pipe exists; this is formatting + a delivery log).
- *Prove:* contract tests against recorded fixtures.
- *Metric:* time from verdict to indicator visible in a SIEM (target <5 s).

## Phase 3 — Analyst experience (~2 weeks)

**3.1 Case timeline + handover**
- *Ship:* ordered timeline (scan → verdict → containment → analyst action),
  PDF export via the existing report generator, one-click "hand to tier 2".
- *Prove:* snapshot test of the rendered PDF structure.
- *Metric:* median analyst time to a defensible handover.

**3.2 Verdict explainability in the UI**
- *Ship:* render `evidence[]` as the arithmetic, per-code, in the dashboard and
  the extension banner (data already returned).
- *Prove:* UI test asserting the arithmetic shown equals `score`.
- *Metric:* analyst overrides per 100 verdicts (should fall).

**3.3 Reporter schema**
- *Ship:* one searchable table of all scanner-reported phishing URLs with
  case links, so a user's report becomes attribution, not a dead end.
- *Prove:* end-to-end test with two different visitor cookies.
- *Metric:* report → case conversion rate.

## Phase 4 — Operate it like a service (~2 weeks)

**4.1 Tokens, roles, audit**
- *Ship:* API token auth for write endpoints, `analyst`/`viewer` roles, append-only
  audit log of every state change.
- *Prove:* 403 matrix tests.
- *Metric:* % write endpoints covered by auth (target 100%).

**4.2 Storage that survives multi-worker**
- *Ship:* SQLite (WAL) for history/cases behind the same interfaces; Redis limiter
  documented as the default in production.
- *Prove:* migration test from the JSON files, concurrent-writer test.
- *Metric:* p95 latency with 4 workers (no regression).

**4.3 Analyst-side OPSEC**
- *Ship:* egress profiles (direct / SOCKS5h / WireGuard) with **fail-closed**
  behaviour, a leak self-test, and a "what the attacker sees" panel showing the
  exact IP/UA/headers your scan exposes.
- *Prove:* a test that refuses to detonate when egress health fails.
- *Metric:* detonations from a non-approved egress (target 0).

**Explicitly not building:** our own VPN/exit network, an anonymity service, any
attack capability, another phishing classifier, third-party mail scraping at scale.
See `SECURITY.md` for why.

---

## How to use this document

Pick the top unfinished item, open an issue with the *metric* in the title
(e.g. "1.2: evidence codes with <1% precision → 0"), and ship the artifact + the
test + the number. A roadmap item without a number is a wish.
