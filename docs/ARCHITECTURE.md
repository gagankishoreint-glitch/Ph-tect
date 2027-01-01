# Architecture & Scoring

Two diagrams and three formulas. If you only read one document before changing
the detection path, read this one — it is the contract between the modules.

---

## 1. Pipeline

```
                        ┌──────────────────────────────────────────┐
  .eml / webmail DOM →  │ email lane: TF-IDF+LR (ml_model)         │
  header paste      →   │ BEC intent (bec_analyzer)                │──┐
  URL               →   │ URL ensemble (url_ml_model)              │  │
  attachment        →   │ identity engine (identity)               │  ├→ scoring.fuse_url
  QR code           →   │ header auth / DNS / TLS / WHOIS          │  │      │
  page DOM          →   │ network probes (url_analyzer)            │──┘      ▼
                        └──────────────────────────────────────────┘   evidence + score + action
                                                                             │
                        ┌────────────────────────────────────────────────────┤
                        ▼                            ▼                       ▼
                  scan history                 case file              containment exports
              (metadata + codes)          (cases.py, JSON)      DNS/hosts/Suricata/Sigma/
                                                                  YARA/DNR/STIX (sanitised)
                                                                             │
                                                                        /api/quality
                                                                  (agreement + evidence use)
```

Everything that produces a number goes through **one** function:
`scoring.fuse_url`. Any new detector must add an evidence code there, not a
`score += 15` inside a route.

## 2. The score

```
score = min( round(max(evidence weights)), 100 )
```

- `identity` contributes its own score (deterministic, trusted).
- The URL ML model is **discounted**: ×0.9 at ≥60%, ×0.6 at 40–59%, ignored below 40%.
  Rationale: a string-only model over-fires on long legitimate hostnames; it may
  escalate a verdict, never dominate one.
- Structural signals are fixed weights (`scoring.EVIDENCE`), e.g.
  `CROSS_DOMAIN_FORM=75`, `HTTP_PASSWORD=70`, `NON_PUBLIC_TARGET=65`, `NO_TLS=20`.
- Because the score *is* the max of the evidence, it can always be reconstructed
  from the response — that is what `evidence[]` and `explain` are for, and what an
  analyst cites in a ticket.

Bands: `SAFE <20 ≤ LOW <40 ≤ MEDIUM <60 ≤ HIGH RISK <80 ≤ CRITICAL`.
Action: `allow <50 ≤ warn <80 ≤ block`.

## 3. Trust boundaries

| Input | Trusted? | Handling |
|---|---|---|
| URL under analysis | No | never fetched without `security_utils`; never written into a rule without `sanitize_indicators` |
| Email body/headers | No | analysed, stored only as bounded metadata |
| Extension payloads | No | capped (`10k` body, `50` links), no persistence, JSON-validated |
| Export targets | No | hostname allowlist; invalid → rejected + counted in `X-Ph-Tect-Rejected` |
| Third-party API responses | No | treated as signals, never as authority over the deterministic engine |

## 4. Extension ↔ server contract

- `POST /api/extension/email-check` — one opened message → fused verdict + per-link verdicts.
- `POST /api/extension/page-check` — URL + DOM signals → `allow | warn | block`.
- `POST /api/extension/link-check` — ≤50 hrefs → per-link verdicts.

All three return `stored: false` and use the same `scoring.fuse_url`, so the
banner in Gmail and the dashboard cannot disagree. Offline, `guard_core.js`
provides a deterministic pre-verdict (lookalikes, `@` tricks, IP hosts,
punycode, shorteners) so protection degrades gracefully when the server is down.

## 5. Adding a detector (checklist)

1. Add the code + weight + category to `scoring.EVIDENCE`.
2. Emit it as a `signal` (structural) or as part of the identity/ML result.
3. Add a parametrised case to `tests/test_blue_team.py::test_fusion_is_explainable_and_bounded`.
4. If it can produce an indicator, prove it survives `sanitize_indicators`.
5. If it can change a level band, check `/api/quality` still reports agreement.
