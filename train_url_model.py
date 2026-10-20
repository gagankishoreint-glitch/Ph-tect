"""
URL Phishing ML Model Trainer (v3, real-world data)
====================================================
Trains an ENSEMBLE of
  * HistGradientBoosting over 35 structured lexical/identity features, and
  * char n-gram TF-IDF + Logistic Regression over the raw URL string,
on balanced samples drawn from large public corpora (Kaggle "Phishing Site
URLs" 549k + URL-Phish 116k -> 622,375 deduplicated URLs), with a
registrable-domain-grouped hold-out so no test domain is ever seen in
training.  A small curated adversarial/anchor set (BENCHMARK_URLS) is added
to training with high sample weight so official brand roots and clean
HTTPS lookalikes are handled correctly.

Run `python fetch_datasets.py` first.  Without the corpora it falls back to
training on the curated benchmark only (clearly reported as such).

Saves url_phishing_model.joblib (ensemble bundle) + url_model_card.json.
"""

import json
import os
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)
from url_features import extract_url_features, FEATURE_NAMES

CARD_PATH = "url_model_card.json"
STRUCT_WEIGHT = 0.4   # chosen on grouped validation experiments (see audit notes)
TEXT_WEIGHT = 0.6

MODEL_PATH = "url_phishing_model.joblib"

# Curated benchmark dataset of representative legitimate and phishing URLs
# covering brand impersonation, IP addresses, DGA strings, deep subdomains, suspicious TLDs, and clean sites.
BENCHMARK_URLS = [
    # Legitimate domains & paths (target = 0)
    ("https://www.google.com", 0),
    ("https://github.com/torvalds/linux", 0),
    ("https://en.wikipedia.org/wiki/Computer_network", 0),
    ("https://www.microsoft.com/en-us/software-download", 0),
    ("https://amazon.com/gp/bestsellers", 0),
    ("https://apple.com/iphone-16-pro", 0),
    ("https://netflix.com/browse", 0),
    ("https://linkedin.com/feed", 0),
    ("https://stackoverflow.com/questions/tagged/python", 0),
    ("https://cloudflare.com/products/zero-trust", 0),
    ("https://www.mit.edu/academics", 0),
    ("https://www.harvard.edu/programs", 0),
    ("https://www.stanford.edu/research", 0),
    ("https://docs.python.org/3/library/socket.html", 0),
    ("https://pypi.org/project/scikit-learn", 0),
    ("https://news.ycombinator.com", 0),
    ("https://medium.com/topic/cybersecurity", 0),
    ("https://reddit.com/r/netsec", 0),
    ("https://bbc.com/news/technology", 0),
    ("https://reuters.com/business", 0),
    ("https://cnn.com/world", 0),
    ("https://nytimes.com/section/technology", 0),
    ("https://wsj.com/news/business", 0),
    ("https://developer.mozilla.org/en-US/docs/Web/HTTP", 0),
    ("https://kernel.org", 0),
    ("https://apache.org", 0),
    ("https://ubuntu.com/download/desktop", 0),
    ("https://gitlab.com/explore", 0),
    ("https://arxiv.org/abs/2103.00020", 0),
    ("https://ieeexplore.ieee.org/document/9000000", 0),
    ("https://whois.domaintools.com", 0),
    ("https://dnschecker.org", 0),
    ("https://iana.org/domains/root/db", 0),
    ("https://icann.org", 0),
    ("https://ietf.org/rfc/rfc5322.txt", 0),
    ("https://cisco.com/c/en/us/products/security.html", 0),
    ("https://ibm.com/security", 0),
    ("https://oracle.com/cloud", 0),
    ("https://salesforce.com/products", 0),
    ("https://zoom.us/join", 0),
    ("https://slack.com/help", 0),
    ("https://atlassian.com/software/jira", 0),
    ("https://dropbox.com/business", 0),
    ("https://spotify.com/us/premium", 0),
    ("https://twitch.tv/directory", 0),
    ("https://paypal.com/signin", 0),
    ("https://chase.com/personal/banking", 0),
    ("https://bankofamerica.com", 0),
    ("https://wellsfargo.com", 0),
    ("https://fidelity.com", 0),
    ("https://schwab.com", 0),
    ("https://vanguard.com", 0),
    ("https://khanacademy.org", 0),
    ("https://coursera.org/browse", 0),
    ("https://edx.org/search", 0),
    ("https://mitpress.mit.edu", 0),
    ("https://springer.com", 0),
    ("https://nature.com", 0),
    ("https://sciencedirect.com", 0),
    ("https://nih.gov", 0),

    # Phishing / Malicious URLs (target = 1)
    ("http://login-verification-paypal-account.xyz/update-auth", 1),
    ("http://198.51.100.12/account/update-billing/login.php", 1),
    ("http://203.0.113.88/secure/signin", 1),
    ("http://185.220.101.5/webscr/login?cmd=_login-run", 1),
    ("https://accounts.google.com.security-alerts-review.top/signin", 1),
    ("http://appleid.apple.com.verify-device-support.club/login", 1),
    ("http://netflix-billing-update-service.online/auth", 1),
    ("http://amazon-account-suspension-warning.site/verify", 1),
    ("http://microsoft-365-password-reset-request.click/portal", 1),
    ("http://wellsfargo-online-banking-security.buzz/login", 1),
    ("http://chase-bank-verify-identity-alert.work/auth", 1),
    ("http://secure-login.chase.com.unauth-session.top/update", 1),
    ("http://paypal.com-webscr-cmd-flow.ml/login?token=894375", 1),
    ("http://bankofamerica-customer-support-notice.gq/login", 1),
    ("http://support-apple-id-locked-action.cf/unlock", 1),
    ("http://facebook-security-checkpoint-appeal.ga/recover", 1),
    ("http://instagram-copyright-infringement-case.tk/appeal", 1),
    ("http://binance-security-kyc-verification.pw/wallet-auth", 1),
    ("http://metamask-seed-phrase-validation.xyz/connect", 1),
    ("http://coinbase-account-restricted-alert.top/verify", 1),
    ("http://dhl-express-package-delivery-redirection.click/tracking", 1),
    ("http://fedex-parcel-pending-fee-payment.work/confirm", 1),
    ("http://usps-tracking-undelivered-post.site/redelivery", 1),
    ("http://irs-tax-refund-claim-portal.online/claim", 1),
    ("http://gov-service-stimulus-application.website/apply", 1),
    ("http://security-update-alert-warning-action.loan/signin", 1),
    ("http://verify-my-account-now-urgent.fit/login", 1),
    ("http://192.168.1.1.attacker-domain.xyz/admin-login", 1),
    ("http://login.microsoftonline.com.oauth-redirect-token.top/auth", 1),
    ("http://signin.aws.amazon.com.iam-credential-review.club/login", 1),
    ("http://dropbox-shared-document-view-sign.click/login", 1),
    ("http://zoom-meeting-invitation-reconnect.online/join", 1),
    ("http://docu-sign-secure-document-portal.website/sign", 1),
    ("http://adobe-pdf-cloud-shared-attachment.site/view", 1),
    ("http://slack-workspace-invitation-token.work/connect", 1),
    ("http://whatsapp-web-qr-session-sync.buzz/connect", 1),
    ("http://telegram-account-verification-code.top/verify", 1),
    ("http://spotify-free-premium-upgrade-reward.xyz/claim", 1),
    ("http://steam-community-free-skins-trade.click/trade", 1),
    ("http://discord-nitro-gift-claim-promo.site/gift", 1),
    ("http://roblox-free-robux-generator-tool.online/claim", 1),
    ("http://walmart-survey-gift-card-winner.work/reward", 1),
    ("http://target-customer-satisfaction-bonus.club/claim", 1),
    ("http://bestbuy-loyalty-points-redemption.buzz/redeem", 1),
    ("http://ebay-unusual-bidding-activity-alert.top/login", 1),
    ("http://aliexpress-order-status-issue.site/confirm", 1),
    ("http://att-yahoo-mail-upgrade-required.online/login", 1),
    ("http://comcast-xfinity-billing-update-center.website/auth", 1),
    ("http://verizon-wireless-rebate-card-processing.club/rebate", 1),
    ("http://tmobile-account-pin-change-request.click/auth", 1),
    ("http://vodafone-bill-payment-gateway.work/pay", 1),
    ("http://orange-telecom-espace-client-login.xyz/auth", 1),
    ("http://bbva-banca-movil-seguridad-alerta.site/login", 1),
    ("http://santander-acceso-clientes-seguridad.top/entrar", 1),
    ("http://caixabank-particulares-seguridad-aviso.online/login", 1),
    ("http://itau-banco-atualizacao-cadastral.website/token", 1),
    ("http://bradesco-seguranca-chave-acesso.club/login", 1),
    ("http://hsbc-security-token-re-synchronization.click/auth", 1),
    ("http://barclays-online-banking-pinentry.buzz/login", 1),
    ("http://lloyds-fraud-detection-security-team.top/alert", 1),

    # v2 adversarial additions: HTTPS clean-looking phish, homoglyphs,
    # typosquats and apex lookalikes (breaks the http/bad-TLD shortcut)
    ("https://paypa1.com/login", 1),
    ("https://g00gle.com/accounts", 1),
    ("https://app1e.com/verify", 1),
    ("https://micros0ft.com/login", 1),
    ("https://amaz0n.com/signin", 1),
    ("https://netf1ix.com/login", 1),
    ("https://faceb00k.com/login", 1),
    ("https://paypal.com@evil.com/login", 1),
    ("https://xn--paypl-5wa.com/login", 1),
    ("https://chaseonline.com/login", 1),
    ("https://mybank-login.com", 1),
    ("https://paypal-secure.com/login", 1),
    ("https://login-paypal.com/verify", 1),
    ("https://apple-id-verify.com/unlock", 1),
    ("https://wells-fargo-online.com/login", 1),
    ("https://bankofamerica-secure.com/signin", 1),
    ("https://instagram-verify.com/appeal", 1),
    ("https://whatsapp-support.com/verify", 1),
    ("https://binance-verify.com/wallet", 1),
    ("https://coinbase-wallet-verify.com/auth", 1),
    ("https://dropbox-login.com/signin", 1),
    ("https://github.io/paypal-login/verify", 1),
    ("https://secure-login-verify-account.com/auth", 1),
    ("https://signin-account-update.com/login", 1),

    # v2 hard negatives: long / hyphenated / login-path legitimate sites
    ("https://very-long-but-legitimate-university-department.example.edu/login", 0),
    ("https://accounts.google.com/signin", 0),
    ("https://login.microsoftonline.com/common/oauth2/authorize", 0),
    ("https://appleid.apple.com/account/manage", 0),
    ("https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go", 0),
    ("https://online.citi.com/US/login.do", 0),
    ("https://www.wellsfargo.com/online-banking/", 0),
    ("https://canvas.instructure.com/login/canvas", 0),
    ("https://myaccount.google.com/security-checkup", 0),
    ("https://id.atlassian.com/login", 0),
    ("https://auth0.com/login", 0),
    ("https://login.gov/sign-in", 0),
    ("https://www.gov.uk/sign-in", 0),
    ("https://single-sign-on.example-university.ac.uk/auth", 0),
    ("https://student-information-system.example.edu/portal/login", 0),
    ("https://library-resources.example.edu/electronic-journals", 0),
    ("https://national-weather-service.example.gov/forecast", 0),
    ("https://open-source-project.github.io/documentation/getting-started", 0),
    ("https://developer.mozilla.org/en-US/docs/Web/Security", 0),
    ("https://cheatsheetseries.owasp.org/cheatsheets/Phishing_Defense.html", 0),
    ("https://haveibeenpwned.com/Passwords", 0),
    ("https://www.cisa.gov/stopransomware", 0),
    ("https://pages.nist.gov/800-63-3/sp800-63b.html", 0),
    ("https://long-established-family-business.example.com/about-us", 0)
]


def generate_augmented_dataset():
    """Extract features for all benchmark URLs into a pandas DataFrame"""
    data = []
    for url, label in BENCHMARK_URLS:
        feat = extract_url_features(url)
        feat['label'] = label
        feat['url'] = url
        data.append(feat)

    df = pd.DataFrame(data)
    return df



# ----------------------------------------------------------------------
# v3 real-world training
# ----------------------------------------------------------------------

def _normalize_url(url):
    url = str(url).strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def _host(url):
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def _feature_row(url):
    try:
        feats = extract_url_features(url)
        return [float(feats.get(k, 0) or 0) for k in FEATURE_NAMES]
    except Exception:
        return [0.0] * len(FEATURE_NAMES)


def extract_matrix(urls):
    """Structured feature matrix, extracted in parallel when possible."""
    urls = list(urls)
    workers = int(os.environ.get("PH_TRAIN_WORKERS", "0")) or min(2, os.cpu_count() or 1)
    if workers > 1 and len(urls) > 2000:
        try:
            import multiprocessing as mp
            ctx = mp.get_context("fork")
            with ctx.Pool(workers) as pool:
                rows = pool.map(_feature_row, urls, chunksize=256)
            return np.asarray(rows, dtype=float)
        except Exception as exc:
            print(f"  parallel extraction failed ({exc}); falling back to sequential")
    return np.asarray([_feature_row(u) for u in urls], dtype=float)


def _metrics(y_true, prob, threshold=0.5):
    pred = (np.asarray(prob) >= threshold).astype(int)
    y_true = np.asarray(y_true)
    out = {
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, pred)), 4),
        "precision_phishing": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall_phishing": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1_phishing": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_true, pred).tolist(),
        "support": int(len(y_true)),
    }
    try:
        out["roc_auc"] = round(float(roc_auc_score(y_true, prob)), 4)
    except Exception:
        out["roc_auc"] = None
    return out


def load_real_world_urls():
    """Load + deduplicate the downloaded corpora. Returns DataFrame or None."""
    from fetch_datasets import dataset_paths
    from identity import registrable_domain
    paths = dataset_paths()
    frames = []
    if paths.get("url_kaggle549"):
        d = pd.read_csv(paths["url_kaggle549"], usecols=["URL", "Label"],
                        encoding="utf-8", on_bad_lines="skip")
        frames.append(pd.DataFrame({
            "url": d["URL"].map(_normalize_url),
            "y": (d["Label"].astype(str).str.lower() == "bad").astype(int),
            "src": "kaggle_phishing_site_urls"}))
    if paths.get("url_phish116"):
        d = pd.read_csv(paths["url_phish116"], usecols=["url", "label"],
                        encoding="utf-8", on_bad_lines="skip")
        frames.append(pd.DataFrame({
            "url": d["url"].map(_normalize_url),
            "y": pd.to_numeric(d["label"], errors="coerce").fillna(0).astype(int),
            "src": "url_phish"}))
    if not frames:
        return None
    df = pd.concat(frames, ignore_index=True)
    raw_count = len(df)
    span = df.groupby("url")["y"].agg(["min", "max"])
    conflicts = set(span.index[span["min"] != span["max"]])
    df = df[~df["url"].isin(conflicts)].drop_duplicates("url").reset_index(drop=True)
    df["domain"] = df["url"].map(lambda u: registrable_domain(_host(u)))
    print(f"Real-world URLs: {raw_count:,} raw -> {len(df):,} unique "
          f"({len(conflicts)} label conflicts dropped)")
    print(f"  legitimate={int((df.y == 0).sum()):,}  phishing={int((df.y == 1).sum()):,}  "
          f"domains={df.domain.nunique():,}")
    return df


def _train_curated_fallback():
    """Legacy behaviour: curated benchmark only (no downloaded corpora)."""
    print("⚠️  No real-world corpora found — run `python fetch_datasets.py`.")
    print("    Falling back to the small curated benchmark (NOT field accuracy).")
    df = generate_augmented_dataset()
    X, y = df[FEATURE_NAMES], df["label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    clf = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42,
                                 class_weight="balanced")
    clf.fit(Xtr, ytr)
    print(classification_report(yte, clf.predict(Xte), target_names=["Legitimate", "Phishing"]))
    joblib.dump(clf, MODEL_PATH)
    print(f"Model saved to {MODEL_PATH}")
    return {"fallback_curated_only": True}


def train_url_model():
    print("=" * 64)
    print("Training URL Phishing Ensemble v3 (real-world corpora)")
    print("=" * 64)
    started = time.time()
    df = load_real_world_urls()
    if df is None:
        return _train_curated_fallback()

    per_class = int(os.environ.get("PH_URL_PER_CLASS", "45000"))
    cap_per_domain = int(os.environ.get("PH_URL_DOMAIN_CAP", "8"))
    df = df.sample(frac=1.0, random_state=42)
    df = df.groupby("domain", group_keys=False).head(cap_per_domain)
    sample = pd.concat([
        df[df.y == 0].head(per_class),
        df[df.y == 1].head(per_class),
    ]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    print(f"Balanced training pool: {len(sample):,} URLs "
          f"(cap {cap_per_domain}/domain, {sample.domain.nunique():,} domains)")

    # Domain-grouped hold-out: no registrable domain appears on both sides.
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    tr_idx, te_idx = next(gss.split(sample, sample.y, groups=sample.domain))
    train, test = sample.iloc[tr_idx].copy(), sample.iloc[te_idx].copy()
    assert not set(train.domain) & set(test.domain), "domain leakage!"
    print(f"Grouped split: train={len(train):,}  test={len(test):,} "
          f"(test phishing rate {test.y.mean():.3f}, 0 shared domains)")

    # Curated anchors/adversarials: train-only, high weight, and never from a
    # domain present in the grouped test set.
    from identity import registrable_domain
    test_domains = set(test.domain)
    curated = [(u, y) for u, y in BENCHMARK_URLS
               if registrable_domain(_host(_normalize_url(u))) not in test_domains]
    cur_urls = [_normalize_url(u) for u, _ in curated]
    cur_y = np.array([y for _, y in curated])
    print(f"Curated anchors added to TRAIN only: {len(curated)} (weight x30)")

    print("Extracting structured features (this is the slow step)...")
    t0 = time.time()
    X_train = extract_matrix(train.url)
    X_test = extract_matrix(test.url)
    X_cur = extract_matrix(cur_urls)
    print(f"  extraction done in {time.time() - t0:.0f}s")

    Xs = np.vstack([X_train, X_cur])
    ys = np.concatenate([train.y.values, cur_y])
    ws = np.concatenate([np.ones(len(train)), np.full(len(cur_y), 30.0)])
    urls_train = np.concatenate([train.url.values, np.array(cur_urls, dtype=object)])

    print("Fitting structured HistGradientBoosting model...")
    struct = HistGradientBoostingClassifier(
        max_iter=350, learning_rate=0.07, max_leaf_nodes=63,
        min_samples_leaf=20, l2_regularization=0.1, random_state=42)
    struct.fit(pd.DataFrame(Xs, columns=FEATURE_NAMES), ys, sample_weight=ws)

    print("Fitting character n-gram TF-IDF + Logistic Regression model...")
    text = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                  max_features=60000, min_df=3, sublinear_tf=True)),
        ("lr", LogisticRegression(C=8.0, max_iter=600)),
    ])
    text.fit(urls_train, ys, lr__sample_weight=ws)

    p_struct = struct.predict_proba(pd.DataFrame(X_test, columns=FEATURE_NAMES))[:, 1]
    p_text = text.predict_proba(test.url.values)[:, 1]
    p_ens = STRUCT_WEIGHT * p_struct + TEXT_WEIGHT * p_text

    metrics = {
        "structured_only": _metrics(test.y, p_struct),
        "text_only": _metrics(test.y, p_text),
        "ensemble": _metrics(test.y, p_ens),
        "by_source": {},
    }
    for src, mask in test.groupby("src").groups.items():
        idx = test.index.get_indexer(mask)
        metrics["by_source"][src] = _metrics(test.y.values[idx], p_ens[idx])

    print("\n── Domain-grouped hold-out (unseen domains) ─────────────")
    for name in ("structured_only", "text_only", "ensemble"):
        m = metrics[name]
        print(f"  {name:<16} acc={m['accuracy']:.4f}  F1={m['f1_phishing']:.4f}  "
              f"P={m['precision_phishing']:.4f}  R={m['recall_phishing']:.4f}  AUC={m['roc_auc']}")
    print(classification_report(test.y, (p_ens >= 0.5).astype(int),
                                target_names=["Legitimate", "Phishing"]))

    card = {
        "model": "ph-tect-url-ensemble-v3",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_seconds": round(time.time() - started, 1),
        "data": {
            "corpora": ["Kaggle Phishing Site URLs (549,346 rows)",
                        "URL-Phish (116,600 rows)",
                        "Ph-tect curated adversarial/anchor set (train only)"],
            "balanced_pool": int(len(sample)),
            "train": int(len(train)), "test": int(len(test)),
            "cap_per_registrable_domain": cap_per_domain,
        },
        "evaluation": {
            "protocol": "GroupShuffleSplit by registrable domain (0 shared domains), "
                        "balanced classes, threshold 0.5",
            "weights": {"structured": STRUCT_WEIGHT, "text": TEXT_WEIGHT},
            **metrics,
        },
        "known_limits": [
            "URL-string evidence only; page content/AiTM/identity engines run alongside.",
            "Character models can over-flag official brand roots; inference caps "
            "official domains via identity.py.",
            "Corpora skew historic (PhishTank/Alexa era); refresh regularly.",
        ],
    }
    bundle = {
        "type": "ph-tect-url-ensemble-v3",
        "struct_model": struct, "text_model": text,
        "struct_weight": STRUCT_WEIGHT, "text_weight": TEXT_WEIGHT,
        "feature_names": FEATURE_NAMES, "metrics": card,
    }
    joblib.dump(bundle, MODEL_PATH)
    with open(CARD_PATH, "w", encoding="utf-8") as fh:
        json.dump(card, fh, indent=2)
    print(f"✅ Saved {MODEL_PATH} and {CARD_PATH}")

    print("\nSanity (raw ensemble probability, before official-domain guard):")
    for u in ["https://github.com", "https://www.paypal.com/signin",
              "https://en.wikipedia.org/wiki/Phishing",
              "https://paypa1.com/login",
              "http://paypal-verification-secure-portal.com/login",
              "http://198.51.100.12/account/update-billing"]:
        row = pd.DataFrame([_feature_row(_normalize_url(u))], columns=FEATURE_NAMES)
        p = STRUCT_WEIGHT * float(struct.predict_proba(row)[0][1]) + \
            TEXT_WEIGHT * float(text.predict_proba([_normalize_url(u)])[0][1])
        print(f"  {p * 100:5.1f}%  {u}")
    return card


if __name__ == '__main__':
    train_url_model()
