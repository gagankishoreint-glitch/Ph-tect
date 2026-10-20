# 🛡️ Ph-tect: Phishing Attack Detection and Prevention Tool

[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Course Project](https://img.shields.io/badge/Course-Computer%20Networks-red.svg)](#computer-networks-foundation)
[![AI Architecture](https://img.shields.io/badge/AI-Dual%20ML%20Engine-brightgreen.svg)](#dual-ai-architecture)

> **Authors:** Gagan Kishore ([@gagankishoreint-glitch](https://github.com/gagankishoreint-glitch)) & Akshat Dubey
> **Course:** Computer Networks  
> **Repository:** [https://github.com/gagankishoreint-glitch/Ph-tect](https://github.com/gagankishoreint-glitch/Ph-tect)  
> **Project Title:** *Phishing Attack Detection and Prevention Tool: Develop a tool capable of detecting and preventing phishing attacks by analyzing URLs, email headers, and content for malicious intent.*

---

## 🎬 Demo Video — Ph-tect Guard walkthrough & how to test

<video src="docs/demo-walkthrough.mp4" controls poster="docs/demo-poster.jpg" width="920"></video>

▶️ **[Watch / download the narrated demo (MP4, 3:52)](docs/demo-walkthrough.mp4)** · poster: `docs/demo-poster.jpg` · GIF preview: `docs/demo-preview.gif`

The video covers: starting the server, loading the extension, the webmail sentinel
catching a PayPal phish and a no-link CEO-fraud (BEC) email inside the demo inbox,
the forced-attention click warning, the cloned-login page banner, the full-page
warning interstitial — and the exact commands to verify everything yourself.
No Gmail account needed: the server ships safe simulations at `/demo/inbox`
and `/demo/fake-login`.

---

## 📖 The Story Behind Ph-tect

Most security tools focus strictly on one layer: traditional email spam filters inspect keyword counts, while web blockers rely on static URL blocklists that quickly become obsolete. 

As part of my **Computer Networks** coursework, I set out to build **Ph-tect**—an integrated security engineering platform designed to investigate attacks at the **network protocol level** and combine protocol inspection with **modern machine learning**.

### Why Network Protocols Matter in Phishing Defense
1. **The Application Layer (SMTP & DNS):** Phishing often succeeds not just because an email looks convincing, but because the attacker exploits the lack of mandatory authentication in the base SMTP protocol. By inspecting Mail Transfer Agent (`Received:`) headers and querying real-time DNS records (`SPF`, `DKIM`, and `DMARC`), we can deterministically prove whether an email has spoofed headers or bypassed authentication.
2. **The Transport Layer (TLS/SSL):** Malicious actors frequently spin up disposable domains using free certificates, self-signed keys, or short-lived hostings. Inspecting the TLS handshake, certificate validity period, Subject Alternative Names (SANs), and cryptographic trust chains exposes infrastructure anomalies before users interact with the page.
3. **The Network Layer (Routing & Inter-Hop Latency):** By tracing packet pathways from the originating client IP through intermediate relay hops, calculating transit delays, and separating public addresses from private bogon hops, Ph-tect uncovers hidden relays and routing discrepancies.
4. **Proactive Prevention Over Passive Detection:** Simply alerting a user is insufficient. Ph-tect translates detection directly into defensive artifacts: **DNS Sinkhole lists** (for Pi-hole / Unbound), **OS Hosts file redirects** (`/etc/hosts`), and **Snort/Suricata Network IDS rules**.

---

## 🌐 Computer Networks Foundation

Ph-tect demonstrates practical applications of core networking syllabus concepts:

```
[Attacker Client] ──(SMTP)──> [Intermediate MTA Relays] ──(SMTP/TLS)──> [Receiving Mail Server]
                                                                                │
                                                            ┌───────────────────┴───────────────────┐
                                                            ▼                                       ▼
                                              [Header & Protocol Engine]               [DNS & TLS Verification]
                                              - Chronological Hop Extraction           - Query A, AAAA, MX, NS
                                              - Inter-hop latency calculation          - Validate SPF (TXT) & DMARC
                                              - Originating Public IP detection        - Audit TLS certs & cipher suite
```

| Network Concept | Implementation in Ph-tect | Technical Details |
| :--- | :--- | :--- |
| **SMTP Relay Forensics** | `header_analyzer.py` | Chronologically parses `Received:` headers from origin to destination, calculates hop transit delays in seconds, and isolates the originating public IP. |
| **DNS Protocol & Security** | `header_analyzer.py` & `url_analyzer.py` | Direct DNS queries for `A` (IPv4), `AAAA` (IPv6), `MX`, `NS`, and `TXT` records, evaluating `v=spf1` authorization and `v=DMARC1` policies. |
| **TLS / SSL Handshake** | `url_analyzer.py` | Interrogates port 443, extracting CA certificate issuer organizations, validity date ranges, SAN lists, and TLS protocol versions. |
| **HTTP Redirection Tracking** | `url_analyzer.py` | Traces HTTP `301`, `302`, `307`, and `308` status code redirect chains to identify URL shortener camouflage and destination mismatches. |
| **Network Defense & Sinkholing** | `prevention_tools.py` | Generates Pi-hole/Unbound DNS sinkholes (`0.0.0.0`), OS hosts loopbacks (`127.0.0.1`), and Snort/Suricata packet filtering rules. |

---

## 🤖 Dual-AI Architecture

To achieve high detection accuracy without over-relying on either content or network features alone, Ph-tect uses a **Dual Machine Learning Engine**:

```mermaid
flowchart TD
    Input[Incoming Email or URL] --> Route{Data Type}

    Route -->|Email Subject & Body| M1["Model 1: Email NLP Classifier\n• Word+char TF-IDF + Logistic Regression\n• 84,181 deduplicated real messages\n• Hold-out: 98.84% accuracy | F1 0.988"]
    
    Route -->|URL & Protocol Attributes| FE[35-Feature Lexical, Identity & Network Extractor]
    FE --> M2["Model 2: URL Ensemble\n• HistGradientBoosting + char TF-IDF/LogReg\n• 622,375 real URLs -> balanced 90k pool\n• Unseen-domain hold-out: 94.91% | F1 0.948"]

    M1 --> Agg[Risk Scoring & Network Protocol Forensics Aggregator]
    M2 --> Agg
    Agg --> Verdict[Final Forensic Verdict & Threat Score: 0-100]
    Verdict --> Defense[Actionable Prevention Exports: DNS Sinkhole / Snort Rules]
```

### Model 1: Email Content NLP Classifier
- **Script:** `train_model.py` | **Inference:** `ml_model.py` | **Model card:** `email_model_card.json`
- **Corpus:** **84,181 deduplicated real messages** from CEAS-08, Enron, Ling-Spam, Nazario phishing, Nigerian Fraud, SpamAssassin and UCI SMS (88,058 raw; conflicting/exact duplicates removed by normalized message hash).
- A dedicated deterministic **BEC/payment-fraud intent engine** (`bec_analyzer.py`) covers no-link executive-impersonation and bank-detail-change fraud that a text classifier cannot see.
- **Pipeline:** word TF-IDF (1–2 grams) + character TF-IDF (3–5 grams) with Logistic Regression.
- **Results:** **98.84% accuracy**, 98.75% precision, 98.83% recall and **0.988 F1** on a 12,628-message stratified hold-out. Cross-corpus stress tests are lower (81.9–92.9% on mixed held-out corpora; only 43.3% recall when Nazario-style phishing is entirely unseen), so the pooled number is not presented as a guarantee on novel campaigns — see `MODEL_EVALUATION.md`.

### Model 2: URL Structural + Raw-URL Ensemble
- **Script:** `train_url_model.py` | **Inference:** `url_ml_model.py` | **Features:** `url_features.py` | **Model card:** `url_model_card.json`
- **Data:** Kaggle Phishing Site URLs (549,346 rows) + URL-Phish (116,600 rows) → **622,375 unique URLs** after deduplication/conflict removal. A balanced 90,000-URL pool is sampled with at most 8 URLs per registrable domain.
- **Feature extraction (35 attributes):** lexical/path/query structure, Shannon entropy, host digit/vowel ratios, subdomain and label structure, IPv4/IPv6, punycode, userinfo, shortener/trusted-platform abuse, TLD/extension risk, credential lures, brand-in-path and the deterministic identity score.
- **Algorithm:** 40% HistGradientBoosting over structured features + 60% character 3–5-gram TF-IDF Logistic Regression over the raw URL. At inference it is fused with `identity.py`, and an official-domain guard prevents the character model from branding genuine `paypal.com`-style roots as impersonation.
- **Evaluation:** domain-grouped hold-out with **0 shared registrable domains** between train and test: **94.91% accuracy**, 96.73% precision, 92.96% recall, **0.948 F1**, 0.986 ROC-AUC on 17,865 URLs. A second 20,000-URL check using domains excluded from the whole pool scored **94.33%**. Full methodology and limitations: `MODEL_EVALUATION.md`.
- The fused verdict powers **every** URL surface: full analysis, quick check, bulk check, links inside emails, and QR-code destinations.

---

## 🛡️ Proactive Prevention & Defense Tools

Ph-tect bridges detection and network defense by generating one-click prevention artifacts via `prevention_tools.py`:

1. **DNS Sinkhole Export (`/export/dns-sinkhole`):**
   - Emits `0.0.0.0 <domain>` lists compatible with **Pi-hole**, **AdGuard Home**, and **Unbound DNS** resolvers to drop malicious DNS queries at the gateway.
2. **Operating System Hosts File (`/export/hosts-blocklist`):**
   - Emits loopback entries (`127.0.0.1` and `::1`) for `/etc/hosts` (macOS/Linux) and `C:\Windows\System32\drivers\etc\hosts`.
3. **Network IDS Rules (`/export/snort-rules`):**
   - Automatically generates Snort/Suricata NIDS signatures detecting HTTP `Host` headers and TLS `SNI` handshakes directed at known phishing domains.
4. **Firewall Drop Script (`/export/firewall-rules`):**
   - Generates executable bash scripts utilizing Linux `iptables` to block packet exchange with malicious IP addresses.
5. **Browser Blocklist (`/export/browser-blocklist`):**
   - Chrome `declarativeNetRequest` rules (JSON) generated from your own high-risk scans (or explicit POST targets; `?demo=1` for samples).
6. **STIX 2.1 Bundle (`/export/stix`):**
   - Shareable indicator bundle for other defenders / threat-intel platforms.
7. **Browser Extension — Ph-tect Guard v3 (`browser-extension/`):**
   - **Webmail sentinel:** on Gmail/Outlook/Yahoo/Proton it reads the *opened* email (sender, subject, body, link hrefs) straight from the page and injects a fused ML + BEC + per-link verdict banner **before you can act on it**; risky links are badged and their clicks intercepted with a forced-attention warning that reveals the real destination.
   - **Page sentinel:** detects credential-harvesting pages from DOM structure (password form + brand on the wrong domain, cross-domain form posts) and warns *before you type*; outbound links are batch-scored and click-guarded.
   - **Click-time interstitial:** CRITICAL hosts are redirected by `declarativeNetRequest` to a full-page warning (acknowledgement + 5 s delay to proceed; hard block when site access isn't granted). Instant offline heuristics cover lookalikes/`@`-tricks/IP hosts when the server is down.
   - **Privacy-first:** MV3 least-privilege (all-sites access is an *optional* runtime permission), only the opened message / checked links go to *your* server, and `/api/extension/*` stores nothing. See `browser-extension/README.md`.

---

## 📁 Project Directory Structure

```
Ph-tect/
├── app.py                      # Flask REST API & Web Dashboard entrypoint
├── requirements.txt            # Python dependencies (pinned & verified)
├── Procfile / runtime.txt      # Deployment configuration
├── LICENSE                     # MIT License
├── README.md                   # Project documentation
│
├── ML Subsystem
│   ├── fetch_datasets.py       # Download public URL/email corpora into data/raw/
│   ├── train_model.py          # Model 1 (Email NLP) v3 training script
│   ├── ml_model.py             # Model 1 inference engine
│   ├── train_url_model.py      # Model 2 (URL ensemble) v3 training script
│   ├── url_ml_model.py         # Model 2 ensemble inference engine
│   ├── url_features.py         # 35-attribute URL feature extractor
│   ├── spam.csv                # Bundled UCI SMS corpus (also fallback)
│   ├── phishing_model.joblib   # Serialized Model 1 pipeline
│   ├── url_phishing_model.joblib # Serialized Model 2 ensemble bundle
│   ├── email_model_card.json / url_model_card.json
│   └── MODEL_EVALUATION.md     # Dataset, leakage-control & accuracy report
│
├── Network & Protocol Analysis
│   ├── header_analyzer.py      # SMTP Received hops, latency & SPF/DKIM/DMARC resolution
│   ├── url_analyzer.py         # WHOIS, DNS (A, AAAA, MX, TXT, NS), SSL/TLS audit
│   ├── prevention_tools.py     # DNS sinkhole, hosts, Snort, and iptables exporter
│   ├── api_integrations.py     # Threat intelligence integration engine
│   ├── attachment_analyzer.py  # Suspicious file extensions & MIME inspector
│   ├── qr_scanner.py           # Quishing (QR code phishing) decoder
│   └── history_feeds.py        # Threat feeds (OpenPhish / URLhaus) & scan history
│
├── identity.py                 # Brand-impersonation / homoglyph / typosquat engine
├── bec_analyzer.py             # BEC & payment-fraud intent engine
├── security_utils.py           # SSRF guard + safe fetcher for attacker-controlled URLs
├── tests/                      # pytest regression suite (adversarial + API tests)
├── browser-extension/          # Ph-tect Guard v3 — webmail + page sentinel (MV3)
├── docs/                       # Demo video, poster and GIF for this README
├── templates/                  # Web dashboard UI templates
├── static/                     # CSS stylesheets, JavaScript, and branding
└── test_samples/               # Verified evaluation & demo test cases
    ├── sample_phishing_email.eml
    ├── sample_legit_email.eml
    └── sample_urls.json
```

---

## 🚀 Getting Started

### 1. Prerequisites & Environment Setup

```bash
# Clone the repository
git clone https://github.com/gagankishoreint-glitch/Ph-tect.git
cd Ph-tect

# Create and activate a Python virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Retrain / Verify Machine Learning Models

```bash
# Download the large public corpora (kept out of git under data/raw/)
python3 fetch_datasets.py

# Train/evaluate both v3 models and regenerate their model cards
python3 train_url_model.py
python3 train_model.py
```

The checked-in `.joblib` artifacts are already trained, so this step is only needed to reproduce or refresh them. Without downloaded corpora the trainers fall back to bundled/demo data and warn loudly; do not quote fallback metrics as v3 accuracy.

### 3. Launch the Application

```bash
# Development
python3 app.py            # debugger only if FLASK_DEBUG=1

# Production (as in the Procfile)
gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120
```
Visit **`http://localhost:5000`** (or `http://localhost:5000/app`) in your browser to access the dashboard.

### 4. Run the test suite

```bash
pip install -r requirements-dev.txt
pytest -q
```

---

## 📡 REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/analyze` | Comprehensive email threat analysis (combining NLP model and embedded links). |
| `POST` | `/analyze-headers` | SMTP Received hop latency, originating IP, and SPF/DKIM/DMARC forensic audit. |
| `POST` | `/analyze-url` | Deep URL inspection (WHOIS, DNS records, SSL/TLS, and URL ML score). |
| `POST` | `/api/ml-url-predict` | Dedicated REST endpoint for URL Machine Learning inference. |
| `GET`  | `/export/dns-sinkhole` | Download automated DNS Sinkhole blocklist (`.txt`). |
| `GET`  | `/export/hosts-blocklist` | Download local OS hosts loopback blocklist (`.txt`). |
| `GET`  | `/export/snort-rules` | Download Snort/Suricata Network IDS rules (`.rules`). |
| `GET`  | `/export/firewall-rules` | Download Linux `iptables` drop script (`.sh`). |
| `POST` | `/generate-report` | Export a forensic PDF investigation report. |
| `POST` | `/analyze-attachment` | Attachment analysis incl. magic-byte checks, embedded URLs and **QR codes inside PDFs/images (quishing chain)**. |
| `POST` | `/scan-qr` | Decode a QR image and immediately score any decoded URL (ML + identity). |
| `GET/POST` | `/export/browser-blocklist` | Chrome `declarativeNetRequest` block rules (`.json`). |
| `GET/POST` | `/export/stix` | STIX 2.1 indicator bundle (`.json`). |

---

## 🧪 Demonstration & Test Cases

Pre-packaged test samples are included under `test_samples/` for evaluation:

1. **`test_samples/sample_phishing_email.eml`**:
   - Spoofed From address (`paypal-security.com` vs Return-Path `attacker-spoofed-mail.xyz`).
   - Failed SPF and DMARC DNS policies.
   - Originating IP: `185.220.101.5` with single-second relay delay.
   - Result: **100% Risk Score (HIGH)**.
2. **`test_samples/sample_legit_email.eml`**:
   - Legitimate GitHub transaction email.
   - Authentic cryptographic DKIM signature and passing SPF.
   - Originating IP: `192.30.252.204` with TLS 1.3 AES-GCM cipher suite.
   - Result: **0% Risk Score (SAFE)**.
3. **`test_samples/sample_urls.json`**:
   - Curated list of malicious vs legitimate URLs for automated benchmarking.

---

## 🔒 Security model (the tool hardens itself too)

A phishing scanner fetches attacker-controlled URLs — that makes SSRF the scanner's own biggest risk. Ph-tect therefore:

- Resolves every target first and **refuses non-public destinations** (loopback, RFC-1918, link-local/cloud-metadata, reserved, non-80/443 ports); redirects are re-validated at every hop; response bodies are size-capped (`security_utils.py`). Set `PH_ALLOW_PRIVATE_URLS=1` only for local development against your own test target.
- Webhook endpoints require `https://` **and** public resolution.
- Scan history is **private per visitor** (anonymous cookie-scoped owner), stored with atomic locked writes.
- Responses carry CSP / `nosniff` / frame / referrer / permissions headers; HSTS on HTTPS. All user-controlled strings are HTML-escaped in the dashboard. Uploads are capped (16 MB request / 10 MB attachment) with zip-bomb guards.
- Production runs under **gunicorn** (see `Procfile`); the Flask debugger requires `FLASK_DEBUG=1`.

## ⚠️ Known limitations (read before trusting a verdict)

1. **Benchmarks are not live-field guarantees:** Model 1 reaches 98.84% on its pooled public-corpus hold-out and Model 2 reaches 94.91% on unseen domains, but both corpora skew historic. Cross-corpus email tests fall to 81.9–92.9%, and entirely unseen Nazario-style phishing recall is only 43.3% for text ML alone. Treat ML as one fused signal and retrain regularly on fresh verified feeds.
2. **URL-string ML cannot judge every trusted-host page:** URL evidence cannot prove that a document/app hosted on a genuine platform is malicious; content/AiTM/visual checks and user caution still matter.
3. **Pasted headers can be forged:** the header analyzer displays a trust warning — `Authentication-Results` are only meaningful from your own provider's authserv-id. DKIM is parsed/alignment-checked, not yet cryptographically verified.
4. **WHOIS needs port 43** and threat feeds need outbound HTTPS; where networks block them, those sections degrade explicitly instead of inventing data.
5. Optional VirusTotal / Google Safe Browsing / AbuseIPDB checks activate only when you set `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_KEY`, `ABUSEIPDB_API_KEY`.

See `AUDIT_AND_ROADMAP.md` for the full pre-upgrade forensic audit and the research behind this design.

---

## 👥 Authors

Developed by **Gagan Kishore** and **Akshat Dubey** for the **Computer Networks** course.  
- GitHub: [@gagankishoreint-glitch](https://github.com/gagankishoreint-glitch)  
- Repository: [Ph-tect](https://github.com/gagankishoreint-glitch/Ph-tect)  
- License: MIT License
