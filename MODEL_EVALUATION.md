# Ph-tect v3 Model Evaluation

**Date:** 2026-10-20  
**Goal:** replace the previous small/demo training sets with large public real-world corpora, reach at least ~90% measured accuracy, and report the result without train/test leakage or exaggerated “field accuracy” claims.

> There is no finite, literal set of “all the world’s phishing datasets.” This release uses several large, canonical, reproducible public corpora and documents every source that was used — and candidates that were inspected but rejected.

## Executive result

| Model | Evaluation protocol | Accuracy | Phishing precision | Phishing recall | Phishing F1 | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|
| URL ensemble | 17,865 URLs; **registrable-domain-grouped hold-out; 0 test domains in training** | **94.91%** | 96.73% | 92.96% | 94.81% | 0.9862 |
| URL ensemble, extra external check | 20,000 additional balanced URLs from domains excluded from the entire 90k training/evaluation pool | **94.33%** | 96.76% | 91.72% | 94.17% | 0.9834 |
| Email classifier | 12,628 messages; stratified hold-out after exact-duplicate removal | **98.84%** | 98.75% | 98.83% | 98.79% | 0.9993 |

These are benchmark results on the public corpora below, **not a guarantee of 94.9%/98.8% accuracy on tomorrow’s live traffic**. Phishing changes quickly, and live class prevalence is heavily legitimate. Section 6 explains the limits.

Machine-readable details are in `url_model_card.json` and `email_model_card.json`.

---

## 1. Data sources

### URL corpora

| Source | Raw rows | Labels used | Role |
|---|---:|---|---|
| Kaggle “Phishing Site URLs”, GitHub mirror `Bhavya-Annabattula/phishing-detection-website` | 549,346 | 392,924 good / 156,422 bad before deduplication | Main URL corpus |
| URL-Phish, `UmmeHabibaMoushi/leakage-resistant-phishing-url-detection` | 116,600 | 100,000 legitimate / 16,600 phishing | Second, independently distributed URL corpus |
| Ph-tect curated set | 168 | Official brand roots, legitimate login pages, homoglyphs, typosquats, `@` tricks, trusted-platform abuse and hard negatives | Train-only anchors/adversarial examples with sample weight ×30; any curated domain present in the test domains was excluded |

Combined URL processing:

- 665,946 raw rows.
- Exact URL deduplication.
- One URL had conflicting labels and was dropped.
- **622,375 unique URLs** remained: 491,490 legitimate and 130,885 phishing across 223,721 registrable domains.
- A balanced 90,000-URL pool was sampled after capping contribution at 8 URLs per registrable domain.
- `GroupShuffleSplit` by registrable domain produced 72,135 training and 17,865 test URLs with **zero shared domains**.

Candidate inspected but not used for deployed URL training: GregaVrbancic’s 88,647-row phishing dataset. It distributes precomputed feature vectors rather than raw URLs, so it cannot be passed through Ph-tect’s exact inference-time feature extractor or character model. Mixing incompatible feature definitions would have made the result less reproducible.

### Email corpora

| Source | Raw messages | Label distribution in the source files |
|---|---:|---|
| CEAS-08 | 39,154 | 17,312 legitimate / 21,842 spam |
| Enron | 29,767 | 15,791 legitimate / 13,976 spam |
| Ling-Spam | 2,859 | 2,401 legitimate / 458 spam |
| Nazario | 1,565 | 1,565 phishing |
| Nigerian Fraud | 3,332 | 3,332 fraud |
| SpamAssassin | 5,809 | 4,091 legitimate / 1,718 spam |
| UCI SMS Spam Collection (`spam.csv`) | 5,572 | bundled legacy corpus |

Combined email processing:

- 88,058 raw messages.
- Subject + body used; text truncated to 3,500 characters for training efficiency.
- Normalized SHA-256 message hashing removed exact duplicates and all conflicting-label duplicates.
- **84,181 unique messages** remained: 43,804 legitimate and 40,377 phishing/spam/fraud.
- Stratified split: 71,553 train / 12,628 test.

The small `PhishingEmailData.csv` in the same redistribution was inspected but excluded because its schema does not expose an unambiguous supervised label in the same form as the seven corpora above.

Downloaded corpora are intentionally **not committed to git**. `fetch_datasets.py` retrieves them into the ignored `data/raw/` directory.

---

## 2. Model architecture

### URL ensemble (`url_phishing_model.joblib`)

A serialized bundle containing:

1. **Structured model — 40% weight**
   - `HistGradientBoostingClassifier`
   - 35 features: lengths, punctuation, path/query structure, entropy, host digit/vowel ratios, subdomain structure, IP/punycode/userinfo, suspicious TLD/extension, shortener/trusted-platform flags, lure terms, identity-engine score and brand-impersonation indicators.
2. **Raw-URL text model — 60% weight**
   - Character-word-boundary TF-IDF, 3–5 grams, 60,000 features.
   - Logistic regression.
3. **Official-domain false-positive guard at inference**
   - Character models can learn that a brand token means phishing because brands appear inside many phishing URLs.
   - If the registrable domain is a known official brand domain and the identity engine is not itself alarmed, ML probability is capped at 12%.
   - This prevents absurdities such as calling `paypal.com/signin` phishing merely because it contains “paypal” and “signin.”

The app still fuses ML with identity, content/AiTM, DNS/TLS, redirect and threat-intelligence evidence. The numbers in this document are for the ML artifacts themselves unless explicitly called fused.

### Email model (`phishing_model.joblib`)

- Word TF-IDF: 1–2 grams, 25,000 features.
- Character TF-IDF: 3–5 grams, 20,000 features.
- Logistic regression (`C=4`).
- The deterministic BEC, header-authentication, embedded-URL and identity engines remain separate fused signals in the application.

---

## 3. Results

### URL ablations

| URL model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Structured features only | 87.66% | 88.76% | 86.25% | 87.49% | 0.9457 |
| Character TF-IDF only | 93.71% | 95.26% | 92.00% | 93.60% | 0.9837 |
| **Ensemble (deployed)** | **94.91%** | **96.73%** | **92.96%** | **94.81%** | **0.9862** |

Confusion matrix on 17,865 unseen-domain URLs:

| Actual \ Predicted | Legitimate | Phishing |
|---|---:|---:|
| Legitimate | 8,647 | 281 |
| Phishing | 629 | 8,308 |

By source on the same hold-out:

| Source | Support | Accuracy | F1 |
|---|---:|---:|---:|
| Kaggle Phishing Site URLs | 14,799 | 94.60% | 95.10% |
| URL-Phish | 3,066 | 96.38% | 90.91% |

### Extra URL external-domain check

After training, the exact 90,000-URL pool was reconstructed. Every URL whose registrable domain appeared anywhere in that pool was excluded, leaving 200,592 candidates. A fresh balanced set of 20,000 URLs (maximum 3 per domain) was sampled:

| Scope | Support | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| All external URLs | 20,000 | **94.33%** | 96.76% | 91.72% | 94.17% | 0.9834 |
| Kaggle subset | 15,380 | 93.59% | 97.15% | 91.97% | 94.49% | 0.9798 |
| URL-Phish subset | 4,620 | 96.77% | 92.45% | 88.92% | 90.65% | 0.9874 |

At the natural phishing prevalence of the combined corpus (21.0%), the external sensitivity/specificity imply 95.83% prevalence-adjusted accuracy. Balanced accuracy remains the safer summary because real browsing prevalence is usually much lower and precision there must be interpreted with base rates.

### Email hold-out

Confusion matrix on 12,628 unseen messages:

| Actual \ Predicted | Legitimate | Phishing/spam |
|---|---:|---:|
| Legitimate | 6,495 | 76 |
| Phishing/spam | 71 | 5,986 |

Per-source pooled-hold-out metrics:

| Source | Support | Accuracy | F1 |
|---|---:|---:|---:|
| CEAS-08 | 5,402 | 99.30% | 99.33% |
| Enron | 4,474 | 98.82% | 98.73% |
| Ling-Spam | 429 | 98.37% | 95.42% |
| SpamAssassin | 836 | 98.56% | 97.44% |
| UCI-SMS | 760 | 95.92% | 85.97% |

Nazario and Nigerian Fraud do not appear separately above because each contains only positive examples; accuracy/F1 require both classes.

---

## 4. Cross-corpus email stress test

Pooled hold-out still allows the model to see every corpus during training. To measure domain shift, each corpus was removed from training and used as the test set:

| Held-out corpus | Test size | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| CEAS-08 | 39,154 source rows | 90.62% | 92.26% | 89.51% | 90.86% | 0.9642 |
| Enron | 29,767 source rows | 81.87% | 76.59% | 88.87% | 82.28% | 0.9124 |
| SpamAssassin | 5,789 | 92.90% | 91.02% | 84.11% | 87.43% | 0.9781 |
| Ling-Spam | 2,855 | 90.65% | 63.54% | 96.92% | 76.76% | 0.9844 |
| Nigerian Fraud (positive only) | 3,279 | — | — | **98.32% recall** | — | — |
| Nazario Phishing (positive only) | 1,551 | — | — | **43.26% recall** | — | — |

The Nazario result is the most important warning in this report: spam corpora do not fully teach credential-phishing language, because good phishing intentionally resembles legitimate transactional mail. The deployed model is trained with Nazario included, but a genuinely novel phishing campaign can still evade the text classifier. That is why Ph-tect also inspects sender/header alignment, embedded URL ML+identity, BEC intent, attachments and QR destinations rather than presenting email-body ML as a sole oracle.

---

## 5. Adversarial and application-level sanity checks

Representative deployed URL-ML outputs:

| URL | ML probability after official-domain guard |
|---|---:|
| `https://github.com` | 12% |
| `https://www.google.com` | 2% |
| `https://www.paypal.com/signin` | 12% |
| `https://accounts.google.com/signin` | 8% |
| `https://login.microsoftonline.com/common/oauth2/authorize` | 6% |
| `https://paypa1.com/login` | 100% |
| `https://g00gle.com/accounts` | 98% |
| `https://paypal.com@evil.com/login` | 100% |
| `http://198.51.100.12/account/update-billing` | 100% |

Dirty corpus URLs such as malformed IPv6 brackets and spaces/percent sequences are regression-tested so feature extraction cannot crash on real-world data.

Application verification after replacing the models:

- Full pytest regression suite passes (48 tests).
- Gunicorn live smoke checks pass for pages/static assets/security headers, BEC and legitimate/phishing email, URL ML, bulk and full URL analysis, headers, all six prevention exports, PDF→QR→URL attachment chain, history privacy, malformed JSON, loopback/cloud-metadata SSRF resistance, webhook SSRF rejection, and graceful no-API-key behavior.
- A crafted PDF invoice containing a QR code to `paypal-verify.xyz/login` scores 95/CRITICAL through the live attachment endpoint.
- A fake PayPal portal scores 90/CRITICAL through full fused `/analyze-url`, with ML at 100%.
- Local inference latency after load: ~4.1 ms per URL prediction and ~1.4 ms per short email prediction on the evaluation sandbox; artifacts are 4.3 MB and 2.0 MB respectively.

During live testing, the firewall export was found to silently omit domain indicators because iptables rules are IP-based. It now lists every domain indicator explicitly as a comment and still generates rules only for public IP literals.

---

## 6. Honest limitations

1. **Historic corpora:** much of the labelled data comes from PhishTank/Alexa-era URL collections and 2001–2008 email corpora. They are far more representative than the previous 168-URL/SMS-only artifacts, but they are not a live 2026 traffic sample.
2. **Balanced evaluation:** balanced accuracy is useful for comparing detectors, but operational precision depends on the true phishing base rate. At very low prevalence, even a small false-positive rate creates many false alarms per true phish.
3. **URL-only ML cannot see page content:** a benign-looking URL on a compromised or trusted platform may require content/AiTM/visual analysis. Ph-tect runs those signals outside the URL ML artifact.
4. **Email label mixture:** positive labels combine phishing, spam and fraud because that is how the source corpora are labelled.
5. **Novel-campaign shift:** cross-corpus results range from 81.87% to 92.90% accuracy on mixed corpora, and unseen Nazario-style phishing recall was only 43.26% for the text-only pipeline.
6. **No automatic freshness:** models should be retrained on a schedule with newly verified OpenPhish/URLhaus/APWG-style feeds and recent enterprise mail where legally available. `fetch_datasets.py` makes the current public-corpus workflow reproducible; it is not yet a streaming threat-feed trainer.

---

## 7. Reproduce

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

python fetch_datasets.py
python train_url_model.py
python train_model.py
pytest -q
```

On the 2-CPU/3.8 GB evaluation sandbox, final training took 38.8 seconds for the URL ensemble and 119.0 seconds for the email model after datasets were present. Useful controls:

- `PH_URL_PER_CLASS` — balanced URL sample size per class (default 45,000).
- `PH_URL_DOMAIN_CAP` — maximum URLs per registrable domain (default 8).
- `PH_TRAIN_WORKERS` — structured feature extraction workers.
- `PH_EMAIL_MAX_CHARS` — email truncation length (default 3,500).
- `PH_DATASET_DIR` — alternate downloaded-corpus root.

If corpora are unavailable, both trainers fall back to bundled data and print a prominent warning; fallback metrics must not be quoted as the v3 results above.
