# 🔬 Ph-tect — Full Forensic Audit & "Never-Seen-Before" Roadmap

> **✅ Implementation status (2026-10-20, same day):** the foundation sprint and roadmap items
> 7.1 (browser click-time blocking + STIX/browser exports), 7.2 (PDF→QR→URL quishing chain),
> 7.3-lite (brand-mismatch / AiTM content signals; full headless detonation remains future work),
> 7.4 (BEC intent engine), 7.5 (identity/homoglyph graph), 7.6-lite (DMARC alignment +
> BIMI/MTA-STS/TLS-RPT; CT monitoring remains future work) and 7.7-lite (feedback corrections queue,
> adversarial regression tests in CI; 100k-scale nightly retraining remains future work) have been
> **implemented and verified** — 37 pytest regressions pass. All P0/P1 items below are fixed unless
> called out as future work in the README's *Known limitations*.
>
> **🎯 v3 real-world ML follow-up (2026-10-20):** both models were retrained on large public corpora.
> URL: 622,375 deduplicated Kaggle + URL-Phish URLs, structured+character ensemble, **94.91% accuracy
> / 0.948 F1 on a registrable-domain-grouped hold-out with zero shared domains** (94.33% on a second
> 20k fresh-domain check). Email: 84,181 deduplicated CEAS-08/Enron/Ling/Nazario/Nigerian/SpamAssassin/
> SMS messages, **98.84% pooled hold-out accuracy**, with cross-corpus domain-shift limits explicitly
> measured (81.9–92.9%; unseen Nazario text-only recall 43.3%). See `MODEL_EVALUATION.md` and the two
> JSON model cards. Full pytest + gunicorn live smoke verification was repeated after replacement.

> **Date:** 2026-10-20 · **Scope:** every file in the repo (45 files) · **Method:** installed the exact
> `requirements.txt` in a clean venv (Python 3.11.2), retrained both ML models from scratch, booted the
> live Flask server, and exercised **all 37 routes** plus direct unit-level probes of every module,
> including malformed-input, SSRF, XSS and adversarial-ML tests. Original model files were restored
> after retraining (`git status` clean). Nothing below is guesswork — every claim was reproduced.

---

## 0. Executive verdict

**Ph-tect is a genuinely above-average course project with one world-class idea buried inside it**
(detection → deployable network-prevention artifacts), wrapped around two ML models whose *headline
metrics are true but scientifically fragile*, and a web app that **must not be deployed publicly in its
current state** (SSRF + stored XSS + debug server + globally-shared scan history).

| Subsystem | Grade | One-line verdict |
|---|---|---|
| Email header forensics (`header_analyzer.py`) | **A−** | Strongest module. Both samples reproduce README exactly (100/high, 0/low), live DNS works. |
| Prevention exporter (`prevention_tools.py`) | **A− idea / C wiring** | The differentiator of the whole project — but the history-fed export path is broken (see P0-1). |
| Attachment analyzer | **B** | Crafted macro-.docx & JS-PDF both caught at 100. Extension-trusting, no magic-byte check. |
| QR scanner | **B** | Real OpenCV round-trip verified (generated a QR, decoded it, flagged high-risk). |
| Email ML model | **C+** | 98% / F1 0.925 **reproduced exactly** — but trained on an *SMS* spam corpus, not email phishing. |
| URL ML model | **C−** | 100% on a 30-sample test set from 120 hand-picked URLs. Fails almost every modern evasion. |
| URL analyzer (WHOIS/DNS/TLS/content) | **B−** | Broad and mostly correct; sequential/slow; WHOIS silently nulls when port 43 blocked. |
| Flask API robustness | **C** | Newer routes validate well; older routes 500/415 on malformed JSON. |
| Security of the app itself | **D** | SSRF by design without guardrails, stored XSS in history, `debug=True` in Procfile path, no security headers. |
| Frontend | **B−** | Rich dashboard, but `static/` is dead code — everything is inlined in an 1,869-line template. |
| Browser extension | **C** | Hardcoded to a *different* deployment hostname; missing `notifications` permission. |
| Tests / CI / deploy hygiene | **F** | Zero automated tests, zero CI. Only `test_samples/`. |

**Inventory:** 17 Python modules · 5,320 lines of Python · 37 Flask routes · 2 templates · 1 MV3
extension · 2 serialized models · 5,572-row dataset · ~9,300 lines total.

---

## 1. What was tested (evidence log)

- ✅ `py_compile` clean on all 17 modules; clean-venv install of `requirements.txt` succeeds.
- ✅ Both `.joblib` models load under the pinned `scikit-learn==1.6.1`.
- ✅ **Retrained Model 1:** 98% accuracy, F1 folds `[0.917, 0.940, 0.911, 0.924, 0.930]`, mean **0.925** —
  README claim is honest. Confusion: 958/8/10/139.
- ✅ **Retrained Model 2:** 100% on test (n=30), CV `[0.857, 1, 1, 1, 1]` mean **0.971** — README claim is
  arithmetically honest, statistically weak (see §4).
- ✅ Test samples: phishing `.eml` → **100/high** (SPF softfail, DKIM fail, DMARC fail, origin
  `185.220.101.5`, 1 s delay); legit `.eml` → **0/low** with *live* GitHub SPF/DMARC/MX records fetched.
  `sample_urls.json` via URL-ML: 79 / 69 / 91 (phish) vs 0 / 0 (legit).
- ✅ All 37 routes hit live: pages, email, headers, URL (full/quick/bulk/expand), QR, attachment,
  exports (GET+POST), history/search/clear, threat-feed, learning×3, PDF reports (valid `%PDF-` bytes
  even for empty input), share create/get, screenshot, webhook test/alert, VT/GSB/AbuseIPDB (correctly
  report "not configured" with no keys), feedback, features/status, 404/405 handling.
- ✅ Crafted attacks: macro `.docx` (VBA+`Shell(`+powershell) → 100 CRITICAL; JS/Launch PDF → 100;
  `invoice.pdf.exe` → 100; ZIP containing `.exe` → only 50 (see P1); QR generated→decoded→flagged.
- ⚠️ Sandbox note: outbound HTTPS here is TLS-intercepted (proxy CA) and WHOIS port-43 is blocked, so
  page-content fetch and WHOIS fields null out *in this sandbox*. DNS, TLS handshake, redirects and
  header-DNS all worked live. Findings that depend on this are marked *(env)*.

---

## 2. ⭐ Everything noteworthy — the genuinely good

1. **The prevention loop is the original idea.** Almost every student phishing project stops at a
   score. Ph-tect emits Pi-hole/Unbound sinkholes, `/etc/hosts` loopbacks, Snort/Suricata HTTP+TLS-SNI
   rules and an `iptables` script (`prevention_tools.py`). Verified byte-level output; private/loopback
   IPs are correctly filtered out of indicators. **This is the seed of the "exclusive" version (§7).**
2. **Computer-Networks grounding is real, not decorative.** Chronological `Received:` hop parsing with
   inter-hop latency + clock-skew detection, public/private/bogon IP classification, live SPF/DMARC/MX
   resolution, TLS SAN/validity audit, redirect-chain domain-crossing — this maps cleanly onto a CN
   syllabus and differentiates it from pure-ML demos.
3. **Header analyzer is demo-proof.** Both packaged samples land exactly on the README's promised
   scores, and the legit sample pulls *real* GitHub DNS records live. Best viva material in the repo.
4. **Honest ML bookkeeping.** Both training scripts print full classification reports + 5-fold CV and
   the numbers reproduce to the third decimal. `ml_model.py` even labels its keyword fallback as a
   fallback ("not presented as ML") — rare integrity.
5. **Graceful degradation everywhere.** Every optional subsystem (PDF, QR, screenshot, share, 3 threat
   APIs) is feature-flagged; the app boots and serves with zero API keys. `/features` + `/api/status`
   expose this cleanly.
6. **Quishing and attachment vectors are covered at all.** Most phishing tools ignore QR and macro
   documents. Ph-tect has working modules for both (QR round-trip proven with a generated code).
7. **Newer routes show real hardening instinct:** input truncation (sender 200 / subject 300 / body
   10k / headers 50k), `get_json(silent=True)` + explicit 400s, per-route rate limits on the expensive
   endpoints, HTTPS-only webhook URLs, JSON 404/429/500 handlers.
8. **Screenshot design is clever:** instead of server-side fetching (SSRF + headless-browser weight),
   it hands the browser a WordPress mShots URL. Zero server cost.

---

## 3. 🐛 Bug registry (all reproduced live)

### P0 — fix before any public deployment

| # | Bug | Evidence |
|---|---|---|
| P0-1 | **Exports ignore real history.** `app.py:725/753/780` reads `s.get('data',{}).get('danger_score')`, but `ScanHistory.add_scan` stores `risk_score` and never a `data` key. | After multiple CRITICAL scans, `GET /export/dns-sinkhole` still returns only the 3 hardcoded demo domains. The flagship feature silently fakes it. |
| P0-2 | **SSRF with no guardrails.** `/analyze-url`, `/quick-url-check`, `/expand-url`, email link-checking and `/webhook/*` fetch/socket arbitrary user URLs. No private-IP/loopback/link-local block, no DNS-rebinding or redirect-to-private check, any port via URL, webhook accepts any `https://` host. | Probed `127.0.0.1:5000`, `[::1]`, `169.254.169.254` (cloud metadata) — server attempted all; webhook probe even delivered a TLS ClientHello to the app's own port (visible in server log). For a *security* tool this is the #1 issue. |
| P0-3 | **Stored XSS + shared-history privacy leak.** `renderHistory`, bulk results, expand results and threat-feed render `s.target` / `r.url` / `i.url` via `innerHTML` **without** the existing `esc()` helper (templates/index.html ~1337/1355/1487/1525). History is one global file — every visitor sees (and can clear) everyone else's scans, unauthenticated. | `esc()` is used correctly in ~30 places and missed exactly where attacker-controlled strings land. Attack: scan an email whose sender/subject contains HTML → executes in the next visitor's History tab. Threat-feed URLs are attacker-controlled by definition. |
| P0-4 | **Production runs the dev server with debugger.** `Procfile` = `web: python app.py` → `app.run(debug=True)` (`app.py:835`), despite `gunicorn` being in requirements. No security headers (`X-Frame-Options`, CSP, HSTS, nosniff all absent); `Server: Werkzeug/2.3.7 Python/3.11.2` leaks versions. | Live header dump. |
| P0-5 | **`/analyze-url` never calls the URL ML model.** The "Dual-AI" second brain is only used for links inside emails and the orphan `/api/ml-url-predict` endpoint (no frontend calls it). | `paypal-verification-secure-portal.com` scores **50 MEDIUM** on `/analyze-url` vs **79%** from the ML model. The headline architecture diagram doesn't match the main code path. |

### P1 — correctness / robustness

| # | Bug | Evidence |
|---|---|---|
| P1-1 | `/expand-url` returns `redirect_count: -1`, empty chain, `success:true` — even for `""` → `https://`. Uses `len(chain)-1`; HEAD-only with no GET fallback (the *other* redirect implementation in `url_analyzer.py` does have one — duplicated logic, divergent quality). | Live responses. |
| P1-2 | Older routes use bare `request.get_json()` → malformed/non-JSON bodies yield **500/415 HTML** instead of JSON 400: `/scan-qr`, `/generate-report`, `/bulk-url-check`, `/expand-url`, `/screenshot`, `/share`, `/feedback`, `/api/*`. `/generate-report` with `{type}` but no `data` → 500 `'data'`. Newer routes (analyze/attachment/webhook) do it right. | Live probes. |
| P1-3 | ZIP containing a `.exe` scores only **50** (="verify the sender") while a bare `.exe` scores 100. `.rar`/`.7z` are accepted by UI+API but only `zipfile` is implemented → "+15 unreadable". No magic-byte verification (docstring claims `python-magic`; it isn't imported or in requirements) — renaming bypasses type routing. Clean small PDFs get +15 "may be a dropper". MD5 only (TI lookups need SHA-256). No `MAX_CONTENT_LENGTH` anywhere → base64-in-JSON memory DoS; zip members read fully into memory (zip-bomb). | Crafted-file tests. |
| P1-4 | **Rate-limit gaps:** `/bulk-url-check` (10 *full* analyses per call ≈ 60 outbound fetches), `/quick-url-check`, `/expand-url`, `/scan-qr`, `/generate-report`, `/api/ml-url-predict` have no per-route limit — only the global 200/day+50/hr. Limiter storage is `memory://` (per-process; breaks under multi-worker gunicorn). | Decorator audit. |
| P1-5 | **Threat feed fails silently:** `/threat-feed` returns `success:true, items:[]` when upstreams are unreachable *(env here, but the code path hides errors)*; `get_phishtank_feed` returns hardcoded 2024 demo rows and is never used by `get_combined_feed`. `check_url_in_feeds`, `get_high_risk_scans`, `get_scan_by_id`, `check_phishtank`, `send_generic_webhook`, `report_to_phishtank`, `ml_model.learn()` are dead code (`/feedback` is a no-op that returns success). | Live + call-graph audit. |
| P1-6 | **Favicon 404 on every page:** templates reference `/static/favicon.ico`; the file sits at repo root. Both `/favicon.ico` and `/static/favicon.ico` → 404. `screenshots/*.png.png` (double extension, ~1.3 MB) are referenced nowhere. | Live. |
| P1-7 | **Extension points at someone else's deployment:** `API_BASE_URL = enterprise-phishing-detector.onrender.com` hardcoded in `background.js`+`popup.js`, no settings UI; `chrome.notifications` used without the `notifications` permission (optional-chaining makes it fail silently); README says "add icons" though icons exist. | Source audit. |
| P1-8 | Header analyzer **trusts pasted `Authentication-Results`** without checking the authserv-id, doesn't verify the DKIM signature cryptographically, and doesn't evaluate DMARC *alignment* (an SPF pass for an unaligned domain counts as pass). Garbage input scores 35 "medium" instead of "unparseable". No ARC/BIMI/MTA-STS. *(Inherent limits of a paste-in tool — but must be disclosed in UI.)* | Code + garbage probe. |
| P1-9 | `share_report.get_report()` builds `f'{report_id}.json'` unsanitized (Flask's `<report_id>` converter blocks `/` over HTTP — verified 404 — but the function itself will open `../../../…/scan_history.json`). Sanitize to `[0-9a-f]{16}` for defense-in-depth. | Direct function probe. |
| P1-10 | History/share persistence is fragile: `scan_history.json` in CWD + `/tmp/shared_reports`, no locking (race under threaded server), ephemeral on Render-style hosts, capped at 100 scans with ever-growing stats counters. `.gitignore` ignores `*.txt` (would swallow your own export examples) but **not** `scan_history.json`. | Live + code. |

### P2 — polish / hygiene

- `static/js/app.js` + `static/css/style.css` are **dead**: neither template loads them; all CSS/JS is
  inlined in `index.html` (1,869 lines). The two copies have already diverged (~15 functions differ).
  Pick one source of truth.
- Leftover scaffolding comments in `app.py` ("ADD THESE ROUTES to app.py") and `static/js/app.js`
  ("REPLACE your captureScreenshot…") reveal paste-in assembly; reviewers notice.
- `requirements.txt` mixes strict pins (Flask 2.3.3 — old) with open floors (`pandas>=2.0` resolved to
  **3.0.6**, `opencv…>=4.8` → **5.0.0**) → builds are not reproducible. `runtime.txt` says 3.11.7;
  README badge claims 3.14.
- Verdict UX inconsistencies: github.com full scan = `0 SAFE` while reasons include cert warnings
  *(env)*; legit GitHub email shows ML 55% "Medium" beside overall 0 "LOW". Reasons should reconcile
  with the headline score.
- `train_url_model.py` sanity check emits sklearn feature-name warnings (the inference path fixed
  this with a DataFrame; the trainer didn't).
- Email rules double-count keywords across subject+body and penalize the word "security" in genuine
  security mail; brand/free-mail check knows only gmail/yahoo/hotmail.

---

## 4. 🤖 ML scientific audit — read this before your viva

**Model 1 (email):** metrics are real, the *dataset* is the problem. `spam.csv` (5,572 rows: 4,825 ham /
747 spam) is the UCI **SMS** Spam Collection ("Go until jurong point…", "Text FA to 87121") — short
text messages from 2005-era, labelled spam≠phishing. Consequences measured live:

| Probe | Score | Reality |
|---|---|---|
| Empty subject+body | 21% | Prior leakage, meaningless |
| BEC invoice fraud ("process payment to updated account…", no link, no keywords) | **22% Low** | The costliest modern phish class — invisible |
| Parcel-redelivery smish-style lure | 22% Low | Miss |
| Trainer's own sanity case "password expires today…" | 47% (⚠️ in its own output) | Borderline fail |
| Legit-style security notification | 47% Medium | False-positive pressure |

**Model 2 (URL):** 120 hand-authored URLs (60/60). Test = 30 URLs the author also wrote. The phish
half is almost uniformly `http://` + hyphen-stuffed + bad-TLD, so top features are `suspicious_tld`
(0.21), `has_https` (0.19), `count_hyphens` (0.16) — the model learned *how the dataset was written*,
not phishing. Adversarial results (live):

| Evasion | ML score | | Evasion | ML score |
|---|---|---|---|---|
| `paypa1.com` (homoglyph) | **1%** | | `docs.google.com/…` abuse | **0%** |
| `g00gle.com` (typosquat) | **0%** | | `github.io/paypal-login` abuse | **1%** |
| `bit.ly/…` shortener | **0%** | | `chaseonline.com` lookalike apex | **0%** |
| `paypal.com@evil.com` (@ trick) | **3%** | | `mybank-login.com` clean phish | **10%** |
| Cyrillic `paуpal.com` | **0%** | | Long legit `.edu` URL | **59%** (FP) |

No edit-distance/homoglyph/IDN handling, no public-suffix parsing (brand check needs `len(parts)>2`
and misses apex lookalikes), `count_at` exists but userinfo semantics aren't modelled, and treating
HTTPS as legitimacy evidence is a decade out of date — most phish today ship valid DV certificates.

**Fix path (research-backed):** train on a real corpus — e.g. LegitPhish (101,219 labelled URLs)
[1](https://pmc.ncbi.nlm.nih.gov/articles/PMC12538017/) or PhreshPhish (~372k pages)
[2](https://www.researchgate.net/publication/393724079_PhreshPhish_A_Real-World_High-Quality_Large-Scale_Phishing_Website_Dataset_and_Benchmark),
sourced from PhishTank/OpenPhish/URLhaus like most published work
[3](https://www.kaggle.com/datasets/victusadi/phishing-urls-dataset-with-extracted-features); add an
**adversarial regression suite** (the table above) to CI so "accuracy" means something; publish a
model card with per-class PR curves instead of a single accuracy number.

---

## 5. 🌐 2025–26 threat landscape — what "exclusive" must beat

Researched for this audit; these are the forces any never-seen-before version has to address:

- **Scale & speed:** APWG counted **971,181 attacks in Q1 2026** and 1,069,681 in Q2 2026 — June 2026
  was the biggest month since April 2023
  [4](https://safetoopen.com/en/resources/phishing-statistics-2026/)
  [5](https://docs.apwg.org/reports/apwg_trends_report_q2_2026.pdf). Median time-to-click is ~21 s —
  detection must be *pre-click*, which is Ph-tect's extension/prevention angle.
- **AiTM reverse-proxy phishing is the defining technique:** live proxies relay the *real* login and
  steal session tokens past MFA; +139% Sep 2025→Mar 2026, ~24% of link phish by Dec 2025
  [6](https://phisheye.com/blog/phishing-trends-statistics-2026). Static page/keyword analysis (all of
  Ph-tect's content checks) structurally cannot see it — you need proxy fingerprinting (§7.3).
- **Quishing exploded and moved into PDFs:** 716,306 unique malicious QR codes in Q3 2025
  [7](https://docs.apwg.org/reports/apwg_trends_report_q3_2025.pdf); Microsoft saw QR volume +146% in
  Q1 2026 with ~70% delivered inside **PDF attachments**
  [6](https://phisheye.com/blog/phishing-trends-statistics-2026). Ph-tect owns both halves of this
  chain (attachment analyzer + QR scanner) but never connects them (§7.2).
- **BEC is where the money is:** Q2 2026 wire-transfer BEC +88%, average ask $61,732
  [5](https://docs.apwg.org/reports/apwg_trends_report_q2_2026.pdf); FBI IC3 BEC losses $3.05B
  [8](https://keepnetlabs.com/blog/top-phishing-statistics-and-trends-you-must-know). BEC has no URL
  and no attachment — Ph-tect scores it 22% (§7.4).
- **AI-authored lures** are now the majority of samples, eroding keyword/TF-IDF signals
  [6](https://phisheye.com/blog/phishing-trends-statistics-2026).
- **Visual-similarity is the academic state of the art** for page classification: Phishpedia-style
  logo/brand identification reaches ~98% detection precision at 0.19 s
  [9](https://www.usenix.org/system/files/sec21-lin.pdf), though 2025 re-evaluations show real-world
  robustness gaps to design around
  [10](https://kevinkoo001.github.io/assets/pdf/usenix25-phishing-slides.pdf).
- **Email auth is now mandatory, not optional:** Gmail/Yahoo (Feb 2024) and Microsoft (May 2025)
  require SPF+DKIM+DMARC for bulk senders
  [11](https://support.google.com/mail/answer/81126?hl=en)
  [12](https://smartreach.io/blog/understanding-yahoo-google-email-sender-policy-feb-2024/), and
  DMARCbis landed as RFC 9989–9991 in May 2026
  [13](https://powerdmarc.com/bulk-email-sender-requirements/) — a header tool that adds alignment +
  BIMI/MTA-STS/TLS-RPT is suddenly very relevant
  [14](https://bigboxhosting.com/guides/email-authentication-2026/).

---

## 6. Claim-by-claim README audit

| README claim | Verdict |
|---|---|
| Email model 98% / F1 0.925 | ✅ Reproduced exactly (on an SMS corpus — disclose this) |
| URL model 100% / F1 0.971 | ⚠️ Arithmetic true, n=120/30 — reframe as "curated benchmark" |
| Phishing sample → 100% HIGH, legit → 0% SAFE | ✅ Reproduced exactly (header engine) |
| 19 URL features incl. Shannon entropy | ✅ Verified in code + API output |
| DNS A/AAAA/MX/NS/TXT + SPF/DMARC | ✅ Live-verified (github.com) |
| TLS issuer/SAN/validity audit | ✅ Works *(env proxy aside)* |
| Exports: sinkhole/hosts/Snort/iptables | ⚠️ POST path works; history-fed GET path broken (P0-1) |
| "Dual-AI" on the main URL flow | ❌ `/analyze-url` doesn't call Model 2 (P0-5) |
| Threat feeds OpenPhish/URLhaus | ⚠️ Code real, fails silently, PhishTank part is demo data |
| Extension "right-click analysis" | ⚠️ Real, but hardwired to a different host; notifications permission missing |
| Python 3.10/3.11/3.14 badge | ⚠️ Tested on 3.11.2; `runtime.txt` pins 3.11.7 |

---

## 7. 🚀 The exclusive, never-seen-before version — build plan

Don't add *more* checkers. Weaponize the two assets nobody else combines: **protocol forensics +
prevention artifacts**. In priority order:

### 7.1 "Detect → Block everywhere in one click" (the headline)
Today the extension only *notifies*. Give it `declarativeNetRequest` dynamic rules so a CRITICAL
verdict **actually blocks navigation** in the browser, while the same scan pushes the domain into the
Pi-hole sinkhole + Suricata rules + a signed STIX 2.1 bundle. One paste → browser, DNS and IDS all
block it in under a second. No student tool (and few commercial ones) close that loop. *Requires P0-1
fix so exports reflect real scans.*

### 7.2 Quishing chain-killer: PDF → QR → detonation
Auto-extract images/QR from PDF & Office attachments inside `attachment_analyzer`, decode with the
existing QR engine, then run the decoded URL through full analysis — one verdict for the whole chain.
This targets the exact vector that grew 146% with 70% PDF delivery (§5). All parts already exist;
nobody has glued them.

### 7.3 AiTM / reverse-proxy fingerprinter
Detonate URLs in a headless browser; flag the AiTM signature: page assets/branding served for brand X
while TLS cert + registrable domain belong to Y, session-cookie proxying behaviour, Evilginx-style
path/cookie artefacts. Pair with a **visual brand-mismatch engine** (screenshot → logo/brand ID à la
Phishpedia → compare against domain). This is the 2026 threat (§5) and it reuses your screenshot
slot — replace mShots with real detonation for high-risk URLs only.

### 7.4 BEC intent engine (the no-link phish)
A classifier for *intent*, not keywords: payment-instruction change, executive impersonation,
reply-chain anomalies, gift-card/wire asks — scored against header identity (display-name spoofing,
lookalike From domain, first-time-sender). Your current stack scores the canonical BEC at 22%; a
dedicated intent lane is a publishable differentiator.

### 7.5 Identity graph for domains
Unicode confusables (UTS #39) + edit-distance + punycode decoding + public-suffix-aware apex
extraction, scored against a brand registry. Fixes the entire §4 evasion table
(`paypa1`, `g00gle`, Cyrillic, `@`-tricks) deterministically — no ML needed.

### 7.6 Header "flight recorder" + real auth verification
Turn hop data into a Wireshark-style timeline (per-hop latency/geo/TLS/auth) — your most CN-native
visual — and upgrade checks to DKIM cryptographic verification, DMARC alignment, ARC chain, BIMI +
MTA-STS/TLS-RPT lookups. Add **Certificate-Transparency monitoring**: watch CT logs for newly-minted
lookalike certs of protected brands and pre-block them *before* the first phish is sent.

### 7.7 Self-improving data flywheel
Nightly OpenPhish/URLhaus/PhishTank ingestion → dedupe → retrain Model 2 on 100k+ real URLs →
adversarial regression gate (§4 table as unit tests) → auto-published model card with drift stats.
Wire `/feedback` (currently a no-op) into a labelled-corrections queue. Add SHAP-style per-feature
attributions and counterfactuals ("would pass if DMARC aligned + domain > 90 days") to every verdict.

### Foundation sprint (do first, ~1–2 days)
P0-1 export wiring · P0-2 SSRF guard (resolve-then-block private ranges, pin IP, re-check redirects,
allowlist ports 80/443, cap response size) · P0-3 `esc()` everywhere + per-session history · P0-4
gunicorn + `debug=False` + security headers · P0-5 fuse Model 2 into `/analyze-url` score · P1-1/P1-2
expand + JSON guards · favicon → `static/` · delete dead `static/*` *or* load it · pin requirements ·
add `tests/` (samples + adversarial table) + GitHub Actions CI.

---

## 8. Final word

The bones are unusually good: a working multi-vector platform whose best idea — *turning verdicts
into network defenses* — is exactly where the field is heading while everyone else races to add
another classifier. Fix the five P0s, retrain on real data with adversarial gates, then build 7.1 +
7.2: at that point "exclusive, never seen before" stops being a slogan and becomes a demo nobody in
the room can match.
