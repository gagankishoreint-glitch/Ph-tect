"""
Ph-tect master regression suite.

Covers the audit findings: identity evasions, BEC intent, SSRF guard,
header samples, prevention exports, attachment/QR chain, API JSON
robustness, per-visitor history privacy and security headers.
Network-dependent assertions are avoided (IP literals instead of DNS).
"""

import base64
import json
import os
import sys
import tempfile
import zipfile
from io import BytesIO

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("PH_HISTORY_FILE", os.path.join(tempfile.mkdtemp(), "history.json"))
os.environ.setdefault("PH_FEEDBACK_FILE", os.path.join(tempfile.mkdtemp(), "feedback.jsonl"))

from identity import analyze_identity
from bec_analyzer import analyze_bec
from security_utils import validate_public_url
from header_analyzer import EmailHeaderAnalyzer
from prevention_tools import PreventionExporter
from attachment_analyzer import AttachmentAnalyzer


# ---------------------------------------------------------------- identity
@pytest.mark.parametrize("url,min_score", [
    ("https://paypa1.com/login", 80),
    ("https://g00gle.com/accounts", 80),
    ("https://paypal.com@evil.com/login", 85),
    ("https://paуpal.com/login", 80),  # Cyrillic у
    ("https://accounts.google.com.security-alerts-review.top/signin", 75),
    ("https://chaseonline.com/login", 55),
    ("https://bit.ly/3xPhish", 35),
    ("https://github.io/paypal-login", 40),
])
def test_identity_catches_evasions(url, min_score):
    assert analyze_identity(url)["score"] >= min_score


@pytest.mark.parametrize("url", [
    "https://github.com",
    "https://paypal.com/signin",
    "https://accounts.google.com/signin",
    "https://en.wikipedia.org/wiki/Phishing",
])
def test_identity_clean_for_official_sites(url):
    assert analyze_identity(url)["score"] == 0


# --------------------------------------------------------------------- BEC
def test_bec_critical_for_canonical_payment_fraud():
    r = analyze_bec(
        "CEO John Smith <john.ceo@gmail.com>", "Urgent task",
        "I need you to process a wire transfer today. Keep this confidential, "
        "do not call me — I am in a meeting and can't talk.")
    assert r["score"] >= 70 and r["level"] == "critical"


def test_bec_invoice_bank_change_flagged():
    r = analyze_bec("ap@vendor-example.com", "Invoice #44",
                    "Please process payment to the updated account ending 8832. "
                    "Our bank details have changed.")
    assert r["score"] >= 40


def test_bec_clean_for_normal_mail():
    r = analyze_bec("notifications@github.com", "[GitHub] PR merged",
                    "Your pull request was merged into main.")
    assert r["score"] == 0


# ------------------------------------------------------------------ SSRF
@pytest.mark.parametrize("url", [
    "http://127.0.0.1/history",
    "http://127.0.0.1:5000/history",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/admin",
    "http://192.168.1.1/",
    "https://8.8.8.8:8080/",
    "ftp://8.8.8.8/file",
])
def test_ssrf_guard_blocks_private_and_odd_targets(url):
    ok, reason, _h, _ips = validate_public_url(url)
    assert ok is False and reason


def test_ssrf_guard_allows_public_ip_literal():
    ok, _r, _h, _ips = validate_public_url("https://8.8.8.8/")
    assert ok is True


# ------------------------------------------------------------ header samples
def _sample(name):
    path = os.path.join(os.path.dirname(__file__), "..", "test_samples", name)
    with open(path) as fh:
        return fh.read()


def test_header_samples_match_readme():
    analyzer = EmailHeaderAnalyzer()
    phish = analyzer.analyze_headers(_sample("sample_phishing_email.eml"))
    legit = analyzer.analyze_headers(_sample("sample_legit_email.eml"))
    assert phish["risk_score"] >= 80 and phish["risk_level"] == "high"
    assert phish["routing_summary"]["originating_ip"] == "185.220.101.5"
    assert phish["alignment"]["dmarc_alignment"] == "not aligned"
    assert legit["risk_score"] <= 10 and legit["alignment"]["dmarc_alignment"] == "aligned"
    assert phish["warnings"]  # forged-header trust warning is surfaced


# --------------------------------------------------------------- prevention
def test_prevention_exports_and_new_formats():
    ex = PreventionExporter()
    items = ["http://login-paypal.xyz/auth", "185.220.101.5", "127.0.0.1", "192.168.1.1"]
    assert "0.0.0.0 login-paypal.xyz" in ex.generate_dns_sinkhole(items)
    assert "tls_sni" in ex.generate_snort_suricata_rules(items)
    assert "127.0.0.1 login-paypal.xyz" in ex.generate_hosts_blocklist(items)
    browser = json.loads(ex.generate_browser_blocklist(items))
    assert browser["indicators"] and browser["rules"][0]["action"]["type"] == "block"
    stix = json.loads(ex.generate_stix_bundle(items))
    assert stix["type"] == "bundle"
    assert any(o["type"] == "indicator" for o in stix["objects"])
    # private IPs never become indicators
    domains, ips = ex.extract_indicators(items)
    assert "127.0.0.1" not in ips and "192.168.1.1" not in ips


# --------------------------------------------------------------- attachments
def test_attachment_renamed_executable_and_zip_exe():
    a = AttachmentAnalyzer()
    renamed = a.analyze_bytes("invoice.pdf", b"MZ" + b"\x00" * 300)
    assert renamed["risk_score"] >= 90 and renamed["detected_type"] == "pe-executable"
    assert len(renamed["sha256"]) == 64

    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("payload.exe", "MZ")
    zipped = a.analyze_bytes("archive.zip", buf.getvalue())
    assert zipped["risk_score"] >= 85 and zipped["is_dangerous"]


def test_attachment_macro_docx():
    a = AttachmentAnalyzer()
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/vbaProject.bin", "AutoOpen Shell( powershell cmd.exe")
        z.writestr("word/document.xml", "enable macros")
    r = a.analyze_bytes("report.docx", buf.getvalue())
    assert r["has_macros"] and r["risk_score"] >= 80


def test_pdf_qr_chain():
    """Quishing: a QR inside a PDF must be decoded and scored."""
    cv2 = pytest.importorskip("cv2")
    pytest.importorskip("pymupdf")
    enc = cv2.QRCodeEncoder_create()
    img = enc.encode("http://paypal-verify.xyz/login")
    img = cv2.resize(img, None, fx=10, fy=10, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255)
    ok, png = cv2.imencode(".png", img)
    assert ok

    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    from reportlab.lib.utils import ImageReader
    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.drawImage(ImageReader(BytesIO(png.tobytes())), 100, 500, width=220, height=220)
    c.save()

    r = AttachmentAnalyzer().analyze_bytes("invoice.pdf", buf.getvalue())
    assert any("paypal-verify.xyz" in q for q in r["qr_codes"])
    assert r["risk_score"] >= 55


# --------------------------------------------------------------------- API
@pytest.fixture(scope="module")
def client():
    import app as app_module
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


@pytest.fixture(scope="module")
def app_module():
    import app as m
    return m


def test_api_email_bec_and_history_privacy(app_module, client):
    r = client.post("/analyze", json={
        "sender": "CEO John Smith <john.ceo@gmail.com>",
        "subject": "Urgent confidential task",
        "body": "I need you to process a wire transfer today. Keep this confidential, do not call me.",
    })
    assert r.status_code == 200
    data = r.get_json()
    assert data["danger_score"] >= 70 and data["bec_score"] >= 70

    mine = client.get("/history").get_json()["scans"]
    assert any(s["type"] == "email" for s in mine)

    # A different visitor must not see my scans
    with app_module.app.test_client() as other:
        theirs = other.get("/history").get_json()
        assert theirs["scans"] == []


def test_api_ml_predict_fused_with_identity(client):
    r = client.post("/api/ml-url-predict", json={"url": "https://paypa1.com/login"})
    assert r.status_code == 200
    assert r.get_json()["combined_score"] >= 80
    r = client.post("/api/ml-url-predict", json={"url": "https://github.com"})
    assert r.get_json()["combined_score"] <= 20


def test_api_malformed_json_returns_400_not_500(client):
    assert client.post("/scan-qr", data="x").status_code == 400
    assert client.post("/generate-report", json={"type": "email"}).status_code == 400
    assert client.post("/expand-url", json={"url": ""}).status_code == 400
    assert client.post("/bulk-url-check", json={"urls": "not-a-list"}).status_code == 400
    assert client.post("/feedback", data="x").status_code == 400


def test_api_security_headers_and_favicon(client):
    r = client.get("/")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in r.headers
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/static/favicon.ico").status_code == 200
    assert client.get("/static/css/style.css").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200


def test_export_post_targets_roundtrip(client):
    r = client.post("/export/dns-sinkhole", json={"targets": ["http://evil-one.xyz/login"]})
    assert r.status_code == 200 and "0.0.0.0 evil-one.xyz" in r.get_data(as_text=True)
    r = client.post("/export/browser-blocklist", json={"targets": ["http://evil-one.xyz/login"]})
    payload = json.loads(r.get_data(as_text=True))
    assert payload["rules"] and "evil-one.xyz" in payload["indicators"]


def test_feedback_is_stored_for_retrain(client):
    r = client.post("/feedback", json={"subject": "s", "body": "b", "is_phishing": True})
    assert r.status_code == 200
    path = os.environ["PH_FEEDBACK_FILE"]
    assert os.path.exists(path) and os.path.getsize(path) > 0


def test_sample_urls_fused_verdicts():
    from url_ml_model import URLPhishingMLModel
    model = URLPhishingMLModel()
    samples = json.load(open(os.path.join(os.path.dirname(__file__), "..",
                                          "test_samples", "sample_urls.json")))
    for item in samples:
        prob, _c, _f, _feat = model.predict(item["url"])
        fused = max(prob, analyze_identity(item["url"])["score"])
        if item["category"] == "phishing":
            assert fused >= 60, item["url"]
        else:
            assert fused <= 20, item["url"]


def test_webhook_to_internal_address_is_rejected(client):
    r = client.post("/webhook/test", json={"webhook_url": "https://127.0.0.1/hook"})
    assert r.status_code == 400
    r = client.post("/webhook/test", json={"webhook_url": "https://169.254.169.254/hook"})
    assert r.status_code == 400


def test_quick_check_flags_homoglyph_without_network_dependence(client):
    r = client.post("/quick-url-check", json={"url": "https://paypa1.com/login"})
    assert r.status_code == 200
    data = r.get_json()
    assert data["risk_score"] >= 50 and data["identity_score"] >= 80


# ------------------------------------------------------- v3 real-world ML
@pytest.fixture(scope="module")
def url_model():
    from url_ml_model import URLPhishingMLModel
    return URLPhishingMLModel()


@pytest.fixture(scope="module")
def email_model():
    from ml_model import PhishingMLModel
    return PhishingMLModel()


def test_url_features_v3_shape_and_dirty_urls():
    from url_features import extract_url_features, FEATURE_NAMES
    assert len(FEATURE_NAMES) == 35
    # Dirty real-world URLs found in the 549k corpus must never crash us.
    for dirty in ("http://[::1/bad-bracket", "http://exa mple.com/%zz",
                  "http://a..b..com/x", ""):
        feats = extract_url_features(dirty)
        assert set(FEATURE_NAMES) <= set(feats)


@pytest.mark.parametrize("url", [
    "https://github.com",
    "https://www.paypal.com/signin",
    "https://accounts.google.com/signin",
])
def test_url_ensemble_official_domains_stay_low(url_model, url):
    prob, _conf, _factors, feats = url_model.predict(url)
    assert prob <= 15, feats  # official-domain false-positive guard
    assert "ensemble_struct_prob" in feats and "ensemble_text_prob" in feats


@pytest.mark.parametrize("url", [
    "https://paypa1.com/login",
    "https://g00gle.com/accounts",
    "http://paypal-verification-secure-portal.com/login",
    "http://198.51.100.12/account/update-billing",
])
def test_url_ensemble_flags_realistic_phish(url_model, url):
    prob, _conf, _factors, _feats = url_model.predict(url)
    assert prob >= 90


def test_email_model_v3_separates_phish_from_ham(email_model):
    phish, _ = email_model.predict(
        "URGENT: account suspended",
        "Your PayPal account has been suspended. Click here to verify immediately.")
    ham, _ = email_model.predict("Lunch tomorrow?", "Are we still on for lunch at noon?")
    assert phish >= 90 and ham <= 20


def test_firewall_export_lists_domain_indicators():
    out = PreventionExporter().generate_firewall_rules(
        ["http://evil-one.xyz/login", "http://185.220.101.5/x"])
    assert "#   domain: evil-one.xyz" in out          # never silently dropped
    assert "-d 185.220.101.5" in out                  # IP literal becomes a rule


def test_model_cards_report_90_percent_plus():
    root = os.path.join(os.path.dirname(__file__), "..")
    with open(os.path.join(root, "url_model_card.json"), encoding="utf-8") as fh:
        url_card = json.load(fh)
    with open(os.path.join(root, "email_model_card.json"), encoding="utf-8") as fh:
        email_card = json.load(fh)
    # URL: domain-grouped hold-out (unseen domains). Email: stratified hold-out.
    assert url_card["evaluation"]["ensemble"]["accuracy"] >= 0.90
    assert email_card["evaluation"]["accuracy"] >= 0.90
    assert url_card["data"]["balanced_pool"] >= 50000
    assert email_card["data"]["messages_unique"] >= 50000


# ------------------------------------------- extension API (Ph-tect Guard v3)
def test_extension_email_check_flags_phish_and_clears_ham(client):
    phish = client.post("/api/extension/email-check", json={
        "sender": "PayPal Security <security@paypal-secure-alerts.xyz>",
        "subject": "URGENT: Your PayPal account has been limited — verify now",
        "body": "We detected unusual activity and your account has been suspended. "
                "Confirm your password within 24 hours.",
        "links": [{"href": "http://paypal-verify.xyz/login", "text": "Verify Account (www.paypal.com)"}],
        "source": "demo"})
    assert phish.status_code == 200
    d = phish.get_json()
    assert d["verdict"] == "PHISHING" and d["danger_score"] >= 60
    assert d["link_verdicts"] and d["link_verdicts"][0]["score"] >= 60
    assert d["stored"] is False  # privacy contract: nothing persisted

    ham = client.post("/api/extension/email-check", json={
        "sender": "GitHub <notifications@github.com>",
        "subject": "[Ph-tect] Pull request merged",
        "body": "Your pull request was successfully merged into main.",
        "links": [{"href": "https://github.com/gagankishoreint-glitch/Ph-tect/pull/1",
                   "text": "View the pull request on github.com"}]})
    d = ham.get_json()
    assert d["verdict"] == "SAFE" and d["danger_score"] <= 35


def test_extension_email_check_detects_bec_without_links(client):
    r = client.post("/api/extension/email-check", json={
        "sender": "CEO John Smith <ceo.john.smith.company@gmail.com>",
        "subject": "Quick confidential task",
        "body": "I need you to process an urgent wire transfer today. Keep this confidential, do not call me.",
        "links": []})
    d = r.get_json()
    assert d["bec_score"] >= 70 and d["verdict"] == "PHISHING"


def test_extension_page_check_blocks_cloned_login(client):
    r = client.post("/api/extension/page-check", json={
        "url": "http://paypal-verify.xyz/login",
        "title": "Log in to your PayPal account",
        "signals": {"has_password_form": True, "form_action_host": "paypal-verify.xyz",
                    "brand_mentions": ["paypal"]}})
    d = r.get_json()
    assert d["action"] == "block" and d["danger_score"] >= 80

    ok = client.post("/api/extension/page-check", json={
        "url": "https://www.paypal.com/signin", "title": "Log in to your PayPal account",
        "signals": {"has_password_form": True, "form_action_host": "www.paypal.com",
                    "brand_mentions": ["paypal"]}})
    assert ok.get_json()["action"] == "allow"


def test_extension_link_check_batch_and_validation(client):
    r = client.post("/api/extension/link-check", json={
        "urls": ["https://github.com", "https://paypa1.com/login", "not-a-url", "ftp://x/y"]})
    d = r.get_json()
    assert len(d["results"]) == 2
    by_url = {x["url"]: x for x in d["results"]}
    assert by_url["https://github.com"]["score"] <= 20
    assert by_url["https://paypa1.com/login"]["score"] >= 80
    assert client.post("/api/extension/link-check", json={"urls": "x"}).status_code == 400
    assert client.post("/api/extension/email-check", json={}).status_code == 400
    assert client.post("/api/extension/page-check", json={}).status_code == 400


def test_demo_pages_render(client):
    inbox = client.get("/demo/inbox")
    assert inbox.status_code == 200 and b"paypal-verify.xyz" in inbox.data
    login = client.get("/demo/fake-login")
    assert login.status_code == 200 and b'Type="password"' in login.data.lower().replace(b' ', b'') or b'password' in login.data.lower()
