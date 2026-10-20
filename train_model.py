"""
Email Phishing/Spam ML Model Trainer (v3, real-world corpora)
==============================================================
Trains a word+character TF-IDF logistic-regression pipeline on the classic
public research corpora redistributed by rokibulroni/Phishing-Email-Dataset:

    CEAS-08, Enron, Ling-Spam, Nazario (phishing), Nigerian Fraud,
    SpamAssassin  ── plus the bundled UCI SMS spam.csv.

That is ~88k raw messages, ~84k after exact-duplicate/conflicting-label
removal.  Labels are normalised to 1 = phishing/spam/fraud, 0 = legitimate.

Evaluation: stratified hold-out over deduplicated message hashes (no exact
message appears on both sides).  Cross-corpus generalisation is weaker than
the pooled number — see email_model_card.json / README for the honest notes.

Run `python fetch_datasets.py` first.  Without corpora it falls back to the
bundled SMS corpus only and says so loudly.

Usage:  python train_model.py
Env:    PH_EMAIL_MAX_CHARS (default 3500)
"""

import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

MODEL_PATH = "phishing_model.joblib"
CARD_PATH = "email_model_card.json"
MAX_CHARS = int(os.environ.get("PH_EMAIL_MAX_CHARS", "3500"))

CORPORA = [
    ("CEAS-08", "email_ceas08"),
    ("Enron", "email_enron"),
    ("Ling-Spam", "email_ling"),
    ("Nazario-Phishing", "email_nazario"),
    ("Nigerian-Fraud", "email_nigerian"),
    ("SpamAssassin", "email_spamassassin"),
]


def _hash(text):
    return hashlib.sha256(re.sub(r"\s+", " ", str(text).lower()).encode()).hexdigest()


def load_email_corpus():
    """Unified, deduplicated DataFrame(text, y, src) or None."""
    from fetch_datasets import dataset_paths
    paths = dataset_paths()
    frames = []
    for name, key in CORPORA:
        if not paths.get(key):
            continue
        d = pd.read_csv(paths[key], usecols=lambda c: c in ("subject", "body", "label"),
                        encoding="utf-8", on_bad_lines="skip")
        text = (d.get("subject", "").fillna("").astype(str) + " " +
                d.get("body", "").fillna("").astype(str)).str.slice(0, MAX_CHARS)
        frames.append(pd.DataFrame({
            "text": text,
            "y": pd.to_numeric(d["label"], errors="coerce").fillna(0).astype(int),
            "src": name}))
        print(f"  {name:<18} {len(d):,} messages")
    if os.path.exists("spam.csv"):
        sms = pd.read_csv("spam.csv", encoding="latin-1")[["v1", "v2"]]
        frames.append(pd.DataFrame({
            "text": sms["v2"].fillna("").astype(str).str.slice(0, MAX_CHARS),
            "y": (sms["v1"] == "spam").astype(int), "src": "UCI-SMS"}))
        print(f"  {'UCI-SMS':<18} {len(sms):,} messages")
    if not frames:
        return None
    df = pd.concat(frames, ignore_index=True)
    raw = len(df)
    df["h"] = df["text"].map(_hash)
    span = df.groupby("h")["y"].nunique()
    df = df[~df["h"].isin(span[span > 1].index)].drop_duplicates("h").drop(columns="h")
    df = df[df["text"].str.strip().str.len() > 0].reset_index(drop=True)
    print(f"Unified corpus: {raw:,} raw -> {len(df):,} unique messages "
          f"(legitimate={int((df.y == 0).sum()):,}, phishing/spam={int((df.y == 1).sum()):,})")
    return df


def build_pipeline():
    return Pipeline([
        ("features", FeatureUnion([
            ("word", TfidfVectorizer(ngram_range=(1, 2), max_features=25000,
                                     min_df=2, sublinear_tf=True, stop_words="english")),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                     max_features=20000, min_df=3, sublinear_tf=True)),
        ])),
        ("clf", LogisticRegression(C=4.0, max_iter=600, random_state=42)),
    ])


def _metrics(y_true, prob):
    pred = (np.asarray(prob) >= 0.5).astype(int)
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


def train_email_model():
    print("=" * 64)
    print("Training Email Phishing Model v3 (real-world corpora)")
    print("=" * 64)
    started = time.time()
    df = load_email_corpus()
    if df is None:
        print("❌ No corpora found. Run `python fetch_datasets.py` (spam.csv missing too).")
        return None
    real_corpora = sorted(set(df.src) - {"UCI-SMS"})
    if not real_corpora:
        print("⚠️  Only the SMS corpus is available — run `python fetch_datasets.py`.")
        print("    Training an SMS-only fallback; do NOT quote it as email accuracy.")

    Xtr, Xte, ytr, yte, _s_tr, s_te = train_test_split(
        df["text"], df["y"], df["src"], test_size=0.15, random_state=42, stratify=df["y"])
    print(f"Stratified split (deduped by message hash): train={len(Xtr):,} test={len(Xte):,}")

    pipeline = build_pipeline()
    print("Fitting word+char TF-IDF logistic regression...")
    pipeline.fit(Xtr, ytr)
    prob = pipeline.predict_proba(Xte)[:, 1]
    metrics = _metrics(yte, prob)
    print("\n── Hold-out results ────────────────────────────────────")
    print(f"  accuracy={metrics['accuracy']:.4f}  F1={metrics['f1_phishing']:.4f}  "
          f"P={metrics['precision_phishing']:.4f}  R={metrics['recall_phishing']:.4f}  "
          f"AUC={metrics['roc_auc']}")
    print(classification_report(yte, (prob >= 0.5).astype(int),
                                target_names=["Legitimate", "Phishing/Spam"]))

    by_source = {}
    yte_v, ste_v = yte.values, s_te.values
    for src in sorted(set(ste_v)):
        mask = ste_v == src
        if mask.sum() >= 30 and len(np.unique(yte_v[mask])) > 1:
            by_source[src] = _metrics(yte_v[mask], prob[mask])

    card = {
        "model": "ph-tect-email-lr-v3",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_seconds": round(time.time() - started, 1),
        "data": {
            "corpora": sorted(set(df.src)),
            "messages_unique": int(len(df)),
            "train": int(len(Xtr)), "test": int(len(Xte)),
            "max_chars_per_message": MAX_CHARS,
        },
        "evaluation": {
            "protocol": "Stratified hold-out after exact-duplicate removal by "
                        "normalised message hash; threshold 0.5",
            **metrics, "by_source": by_source,
        },
        "known_limits": [
            "Pooled hold-out is optimistic vs a brand-new corpus: in controlled "
            "experiments, training without CEAS-08 and testing on it gave ~0.91 "
            "accuracy and without Enron ~0.82 (domain shift).",
            "Corpora are historic (2001-2008 era + Nazario/Nigerian sets); modern "
            "AI-written BEC is handled by bec_analyzer/header/identity signals.",
            "Label 1 mixes phishing, spam and fraud (the corpora's own labels).",
        ],
    }
    joblib.dump(pipeline, MODEL_PATH)
    with open(CARD_PATH, "w", encoding="utf-8") as fh:
        json.dump(card, fh, indent=2)
    print(f"✅ Saved {MODEL_PATH} and {CARD_PATH}")

    print("\nSanity:")
    for text in [
        "URGENT: Your PayPal account has been suspended. Click here to verify immediately.",
        "Hey, are we still on for lunch tomorrow?",
        "Congratulations! You've won $1,000,000. Claim your prize now.",
        "Please find attached the Q3 report we discussed in the meeting.",
        "Your mailbox password expires today. Update it now to avoid losing access.",
    ]:
        p = float(pipeline.predict_proba([text])[0][1])
        print(f"  {p * 100:5.1f}%  {text[:64]}")
    return card


if __name__ == "__main__":
    train_email_model()
