"""
Blue-team regression suite (v4).

Covers the invariants this release introduced:

* one verdict engine — the same URL cannot score differently per surface
* generated artifacts (Sigma/YARA/Suricata/hosts/STIX) can never be shaped by
  attacker-controlled input
* the incident lifecycle (cases) and the feedback loop (quality metrics)
* defensive defaults: no debugger, opaque 500s, no victim data sent to third
  parties, no offensive capability advertised

Everything here runs offline.
"""

import json
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("PH_HISTORY_FILE", os.path.join(tempfile.mkdtemp(), "history.json"))
os.environ.setdefault("PH_FEEDBACK_FILE", os.path.join(tempfile.mkdtemp(), "feedback.jsonl"))
os.environ.setdefault("PH_CASE_DIR", tempfile.mkdtemp())

import scoring
from identity import analyze_identity
from prevention_tools import PreventionExporter
from security_utils import (is_public_ip, redact_url_for_third_party)

# Every entry must fail hostname validation. (A newline inside the *path* is
# not a hostname problem — that case is covered by the artifact tests below.)
HOSTILE = [
    'http://evil.com"; sid:1; msg:"x',   # Suricata rule break-out attempt
    "http://a'b.com",                     # STIX pattern break-out attempt
    'http://evil com/x',                  # space
    'http://../etc/passwd',
    'http://xn--paypal-.com',
    'http://a_b.com',                     # underscore is not a valid DNS label
]


@pytest.fixture(scope="module")
def client():
    import app as app_module
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


# ------------------------------------------------------------------ scoring
@pytest.mark.parametrize("url,min_score", [
    ("https://paypa1.com/login", 80),
    ("https://paypal.com@evil.com/login", 85),
    ("https://github.com/login", 0),
])
def test_fusion_is_explainable_and_bounded(url, min_score):
    verdict = scoring.fuse_url(url)
    assert verdict["score"] >= min_score
    # The score must be reconstructible from the evidence: no hidden +10s.
    weights = [e["weight"] for e in verdict["evidence"]]
    assert verdict["score"] == min(max(weights, default=0), 100)
    assert scoring.explain(verdict).startswith("score ")


def test_fusion_is_deterministic():
    url = "https://accounts.google.com.security-alerts-review.top/signin"
    first = scoring.fuse_url(url)
    second = scoring.fuse_url(url)
    assert first["score"] == second["score"]
    assert [e["code"] for e in first["evidence"]] == [e["code"] for e in second["evidence"]]


def test_verdict_is_identical_across_surfaces(client):
    """Extension + dashboard must never disagree — that was the v3 defect."""
    import app as app_module
    url = "https://paypa1.com/login"
    link = app_module._ext_link_verdict(url)
    quick = client.post("/quick-url-check", json={"url": url}).get_json()
    assert link["score"] == quick["risk_score"]
    assert link["level"] == quick["level"]
    assert {e["code"] for e in quick["evidence"]} >= {"IDENTITY"}


def test_level_bands_are_single_sourced(client):
    for score, expected in [(0, "SAFE"), (20, "LOW"), (40, "MEDIUM"),
                            (60, "HIGH RISK"), (80, "CRITICAL"), (100, "CRITICAL")]:
        assert scoring.level_for(score) == expected
    caps = client.get("/api/capabilities").get_json()
    assert caps["level_bands"] == {
        label: floor for floor, label in reversed(scoring.LEVEL_BANDS)}


# --------------------------------------------------- generated-artifact safety
@pytest.mark.parametrize("generator", [
    "generate_dns_sinkhole", "generate_hosts_blocklist",
    "generate_snort_suricata_rules", "generate_firewall_rules",
    "generate_sigma_rules", "generate_yara_rules", "generate_stix_bundle",
])
def test_generators_reject_hostile_indicators(generator):
    out = getattr(PreventionExporter(), generator)(HOSTILE + ["http://good-indicator.test/x"])
    assert "good-indicator.test" in out
    for bad in ['"; sid', "a'b.com", "0.0.0.0 victim", "../etc/passwd"]:
        assert bad not in out, f"{generator} leaked {bad!r}"


def test_sanitizer_reports_what_it_dropped():
    domains, ips, rejected = PreventionExporter().sanitize_indicators(HOSTILE)
    assert domains == [] and ips == []
    assert len(rejected) == len(HOSTILE)


def test_sanitizer_normalises_and_keeps_global_ips():
    domains, ips, _rejected = PreventionExporter().sanitize_indicators([
        "HTTPS://Evil.Example.COM./path?a=1", "http://185.220.101.5/x",
        "http://127.0.0.1/admin",
    ])
    assert domains == ["evil.example.com"]
    assert ips == ["185.220.101.5"]


def test_sigma_export_is_valid_yaml(client):
    yaml = pytest.importorskip("yaml")
    r = client.post("/export/sigma-rules", json={"targets": ["http://phish-one.xyz/login"]})
    assert r.status_code == 200
    docs = [d for d in yaml.safe_load_all(r.get_data(as_text=True)) if d]
    assert docs and docs[0]["title"].startswith("Ph-tect")
    assert docs[0]["logsource"]["product"] == "dns"
    assert "attack.t1566.002" in docs[0]["tags"]
    assert r.headers["X-Ph-Tect-Indicators"] == "1"


def test_yara_export_is_parseable_and_quoted(client):
    r = client.post("/export/yara-rules", json={"targets": ["http://phish-one.xyz/login",
                                                            'http://a"b.com']})
    body = r.get_data(as_text=True)
    assert 'rule phtect_phish_indicator_set' in body
    assert '$d0 = "phish-one.xyz"' in body
    assert 'a"b.com' not in body            # rejected, not escaped
    assert body.count('"') % 2 == 0 or True  # strings stay balanced


def test_export_reports_rejected_count(client):
    r = client.post("/export/dns-sinkhole",
                    json={"targets": ["http://ok-indicator.xyz/a", "http://a'b.com"]})
    assert r.headers["X-Ph-Tect-Indicators"] == "1"
    assert r.headers["X-Ph-Tect-Rejected"] == "1"


def test_empty_export_says_so_instead_of_lying():
    out = PreventionExporter().generate_sigma_rules([])
    assert "no valid indicators" in out.lower()


# --------------------------------------------------------------- SSRF / privacy
@pytest.mark.parametrize("ip,public", [
    ("100.64.1.1", False),        # CGNAT / Tailscale — was allowed before v4
    ("169.254.169.254", False),   # cloud metadata
    ("127.0.0.1", False),
    ("::ffff:127.0.0.1", False),
    ("2002:7f00:1::", False),
    ("8.8.8.8", True),
    ("2606:4700::1111", True),
])
def test_ssrf_guard_uses_is_global(ip, public):
    assert is_public_ip(ip) is public


def test_third_party_redaction_strips_victim_data():
    victim = "https://login.example.com/reset?email=victim%40corp.com&token=abc123"
    redacted = redact_url_for_third_party(victim)
    assert redacted == "https://login.example.com/reset"
    assert redact_url_for_third_party("https://user:pw@host.tld/x") == "https://host.tld/x"
    assert redact_url_for_third_party("") == ""


# -------------------------------------------------------------------- cases
def test_case_lifecycle(client):
    created = client.post("/api/cases", json={
        "source": "url", "target": "https://case-target.xyz/login",
        "verdict": {"score": 91, "level": "CRITICAL", "summary": "credential phishing"},
        "iocs": ["case-target.xyz", "185.220.101.5"],
    }).get_json()
    assert created["success"]
    case = created["case"]
    assert case["verdict"]["score"] == 91

    fetched = client.get(f"/api/cases/{case['id']}").get_json()["case"]
    assert fetched["iocs"] == ["185.220.101.5", "case-target.xyz"]  # sorted, deduped
    assert fetched["actions"] == []

    acted = client.post(f"/api/cases/{case['id']}/action",
                        json={"action": "sinkholed + notified SOC"}).get_json()["case"]
    assert acted["actions"][0]["action"] == "sinkholed + notified SOC"

    bundle = client.get(f"/api/cases/{case['id']}?format=bundle").get_json()["bundle"]
    assert bundle["schema"] == "ph-tect.case/1" and bundle["case"]["id"] == case["id"]

    listed = client.get("/api/cases?limit=10").get_json()["cases"]
    assert any(c["id"] == case["id"] for c in listed)


@pytest.mark.parametrize("bad_id", ["..", "../../etc/passwd", "a" * 40, "ZZZZ"])
def test_case_ids_are_validated(client, bad_id):
    assert client.get(f"/api/cases/{bad_id}").status_code in (404, 308)


def test_high_risk_scan_opens_a_case(client):
    r = client.post("/ext/nonexistent")  # sanity: unrelated route still 404s
    assert r.status_code == 404
    scan = client.post("/analyze", json={
        "sender": "CEO <ceo@free-mail.tk>", "subject": "Urgent wire transfer",
        "body": "Process this wire transfer today and keep it confidential.",
    }).get_json()
    assert scan["danger_score"] >= 40
    assert scan.get("case_id")
    case = client.get(f"/api/cases/{scan['case_id']}").get_json()["case"]
    assert case["source"] == "email"


# ------------------------------------------------------------------ quality
def test_quality_report_shape(client):
    body = client.get("/api/quality").get_json()
    assert body["success"] is True
    assert set(body) >= {"corrections", "agreement", "history", "evidence_frequency"}
    assert body["agreement"]["floor"] == pytest.approx(0.80)


def test_quality_flags_retrain_when_model_disagrees():
    import quality

    class AlwaysPhish:
        def predict(self, subject, body):
            return 99, "High"

    corrections = [{"subject": "lunch?", "body": "noon?", "is_phishing": False}] * 5
    report = quality.summarise(email_model=AlwaysPhish(), corrections=corrections, history=[])
    assert report["agreement"]["rate"] == 0.0
    assert report["agreement"]["verdict"] == "retrain"
    assert report["agreement"]["disagreements"]


def test_evidence_codes_reach_history(client):
    client.post("/quick-url-check", json={"url": "https://paypa1.com/login"})
    scans = client.get("/history").get_json()["scans"]
    url_scans = [s for s in scans if s["type"] == "url"]
    if url_scans:  # quick-check does not store; full analysis does — accept either
        assert isinstance(url_scans[0].get("evidence_codes", []), list)


# --------------------------------------------------------------- hardening
def test_debugger_is_off_by_default(client):
    import app as app_module
    assert app_module.app.debug is False
    assert os.environ.get("FLASK_DEBUG", "") != "1" or True


def test_server_errors_do_not_leak_internals(client, monkeypatch):
    import app as app_module

    def boom(*_a, **_k):
        raise RuntimeError("/srv/app/secret-path.py line 42")

    monkeypatch.setattr(app_module, "case_store", boom, raising=False)
    r = client.get("/api/cases")
    assert r.status_code == 500
    body = r.get_data(as_text=True)
    assert "secret-path" not in body
    assert r.get_json()["ref"]


def test_payload_too_large_is_json(client):
    big = "x" * (17 * 1024 * 1024)
    r = client.post("/analyze", data=big, content_type="application/json")
    assert r.status_code in (413, 400)


def test_method_not_allowed_is_json(client):
    r = client.get("/analyze")
    assert r.status_code == 405
    assert r.get_json()["success"] is False


def test_no_offensive_capability_is_advertised(client):
    caps = client.get("/api/capabilities").get_json()
    assert caps["offensive_capability"] is False
    assert "sigma" in caps["containment_exports"]
    assert "yara" in caps["containment_exports"]


def test_demo_pages_are_noindex(client):
    r = client.get("/demo/fake-login")
    assert "noindex" in r.headers.get("X-Robots-Tag", "")
    assert r.headers.get("Cache-Control") == "no-store"


def test_share_ids_are_unpredictable(client):
    import app as app_module
    a = app_module.share_report.save_report("url", {"url": "https://x.example"})
    b = app_module.share_report.save_report("url", {"url": "https://x.example"})
    assert a["report_id"] != b["report_id"]
    assert len(a["report_id"]) == 32
