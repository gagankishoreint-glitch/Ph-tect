"""
URL Machine Learning Inference Engine
=====================================
Loads url_phishing_model.joblib and computes real-time ML risk predictions.

v3 artifact (see train_url_model.py / url_model_card.json): an ensemble of
  * a gradient-boosted model over 35 structured lexical/identity features, and
  * a character n-gram TF-IDF logistic-regression model over the raw URL,
trained on ~90k balanced real-world URLs drawn from 622,375 deduplicated
URLs (Kaggle Phishing Site URLs + URL-Phish + a curated adversarial set).

Older single-model artifacts (plain estimators with predict_proba) are still
supported so the app never breaks if someone retrains the legacy way.
"""

import os
import joblib
import pandas as pd
from url_features import extract_url_features, FEATURE_NAMES

MODEL_PATH = os.path.join(os.path.dirname(__file__), "url_phishing_model.joblib")


def _normalize(url):
    url = (url or "").strip()
    if url and not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


class URLPhishingMLModel:
    def __init__(self):
        self.trained = False
        self.model = None          # legacy single estimator OR v3 ensemble dict
        self.metrics = {}
        self._load_model()

    def _load_model(self):
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                if isinstance(self.model, dict):
                    self.metrics = self.model.get("metrics", {}) or {}
                self.trained = True
                print("✅ URL ML model loaded successfully")
            except Exception as e:
                print(f"⚠️ URL ML model failed to load: {e}")
        else:
            print("⚠️ url_phishing_model.joblib not found. Run python3 train_url_model.py")

    # ------------------------------------------------------------------
    def _ensemble_probability(self, url, features):
        """Return (probability 0..1, detail dict) for the v3 ensemble dict."""
        bundle = self.model
        detail = {}
        probs, weights = [], []

        struct = bundle.get("struct_model")
        if struct is not None:
            names = bundle.get("feature_names", FEATURE_NAMES)
            row = pd.DataFrame([[features.get(k, 0) for k in names]], columns=names)
            p = float(struct.predict_proba(row)[0][1])
            detail["struct_prob"] = round(p, 4)
            probs.append(p)
            weights.append(float(bundle.get("struct_weight", 0.4)))

        text = bundle.get("text_model")
        if text is not None:
            p = float(text.predict_proba([_normalize(url)])[0][1])
            detail["text_prob"] = round(p, 4)
            probs.append(p)
            weights.append(float(bundle.get("text_weight", 0.6)))

        if not probs:
            raise ValueError("ensemble artifact contains no usable sub-models")
        total_w = sum(weights) or 1.0
        return sum(p * w for p, w in zip(probs, weights)) / total_w, detail

    def predict(self, url):
        """
        Analyze a URL using the trained ensemble.

        Returns:
            probability (int 0-100), confidence (str),
            top_factors (list[str]), features (dict)
        """
        features = extract_url_features(url)
        top_factors = []

        if features['brand_spoofed']:
            top_factors.append("Brand impersonation / lookalike domain mimicking a legitimate service")
        if features['identity_score'] >= 40:
            top_factors.append(f"Identity engine risk {features['identity_score']}/100 (homoglyph/typosquat/userinfo-style signals)")
        if features['is_ip']:
            top_factors.append("Host is a raw numerical IP address instead of a registered domain")
        if features['has_userinfo']:
            top_factors.append("URL userinfo (@) hides the real destination host")
        if features['has_punycode']:
            top_factors.append("Punycode/IDN hostname — check the decoded name character-by-character")
        if features['is_shortener']:
            top_factors.append("URL shortener hides the real destination")
        if features['trusted_platform']:
            top_factors.append("Hosted on a free trusted platform — page owner is not the platform")
        if features['suspicious_tld']:
            top_factors.append("Domain uses a high-abuse / high-risk Top-Level Domain")
        if features['count_hyphens'] >= 2:
            top_factors.append(f"Excessive hyphens in hostname ({features['count_hyphens']})")
        if features['domain_entropy'] >= 3.8:
            top_factors.append(f"High hostname entropy ({features['domain_entropy']}), indicating randomized or DGA domain")
        if features['suspicious_keyword_count'] >= 1:
            top_factors.append(f"Contains security/credential lure keywords ({features['suspicious_keyword_count']} detected)")
        if not features['has_https']:
            top_factors.append("Transmitted over insecure plain HTTP without TLS encryption")

        if not self.trained or self.model is None:
            heur_score = min(max(len(top_factors) * 20, features['identity_score']), 95)
            confidence = "High" if heur_score >= 60 else "Medium" if heur_score >= 30 else "Low"
            return heur_score, confidence, top_factors, features

        try:
            if isinstance(self.model, dict):
                prob, detail = self._ensemble_probability(url, features)
                features.update({f"ensemble_{k}": v for k, v in detail.items()})
                # False-positive guard: character models learn "brand word =>
                # phishing" from corpora where brands mostly appear inside
                # phishing URLs. A registrable domain that IS the brand's
                # official domain cannot be brand impersonation, so cap it
                # unless the identity engine itself is alarmed.
                try:
                    from identity import analyze_identity
                    ident = analyze_identity(_normalize(url))
                    if ident.get("official_domain") and ident.get("score", 0) < 40:
                        if prob > 0.12:
                            top_factors.append("Official brand domain — ML score capped by the impersonation false-positive guard")
                        prob = min(prob, 0.12)
                except Exception:
                    pass
            else:  # legacy single estimator over structured features
                row_df = pd.DataFrame([[features[k] for k in FEATURE_NAMES]], columns=FEATURE_NAMES)
                prob = float(self.model.predict_proba(row_df)[0][1])

            probability = int(round(max(0.0, min(prob, 1.0)) * 100))
            confidence = "High" if probability >= 70 else "Medium" if probability >= 40 else "Low"
            return probability, confidence, top_factors, features

        except Exception as e:
            print(f"URL ML prediction error: {e}")
            heur_score = min(max(len(top_factors) * 20, features['identity_score']), 95)
            return heur_score, "Low", top_factors, features
