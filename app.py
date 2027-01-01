"""
Phishing Intelligence Platform v4.0 — blue-team edition

Detection → evidence → containment → detection content, for defenders.
This project contains no offensive capability by design: it reads attacker
infrastructure, never interacts with it (see SECURITY.md).
"""

from flask import (Flask, render_template, request, jsonify, send_file, Response, g,
                   send_from_directory, make_response)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import datetime, hashlib, logging, os, re, requests, socket, ssl, json, base64, uuid
from urllib.parse import urlparse
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from url_analyzer import analyze_url_comprehensive
from attachment_analyzer import get_attachment_analyzer
from webhook_alerts import get_webhook_alerter
from header_analyzer import EmailHeaderAnalyzer
from history_feeds import ScanHistory, ThreatFeed, LearningCenter
from security_utils import (validate_public_url, safe_fetch_head,
                            redact_url_for_third_party)
import scoring
from cases import get_case_store
import quality as quality_metrics
from identity import analyze_identity
from bec_analyzer import analyze_bec, FREE_PROVIDERS

logger = logging.getLogger("phtect")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(os.environ.get("PH_LOG_LEVEL", "INFO").upper())


# API Integrations
try:
    from api_integrations import get_threat_intelligence, VirusTotalAPI, GoogleSafeBrowsingAPI, AbuseIPDBAPI
    threat_intel = get_threat_intelligence()
    API_INTEGRATIONS_ENABLED = True
except Exception as e:
    print(f"API Integrations disabled: {e}")
    API_INTEGRATIONS_ENABLED = False
    threat_intel = None

try:
    from report_generator import PhishingReportGenerator
    REPORTS_ENABLED = True
except: REPORTS_ENABLED = False

try:
    from qr_scanner import get_qr_scanner
    qr_scanner = get_qr_scanner()
    QR_ENABLED = True
except Exception as e:
    print(f"QR Scanner disabled: {e}")
    QR_ENABLED = False

try:
    from screenshot_capture import get_screenshot_capture
    screenshot_capture = get_screenshot_capture()
    SCREENSHOT_ENABLED = True
except Exception as e:
    print(f"Screenshot disabled: {e}")
    SCREENSHOT_ENABLED = False

try:
    from share_report import get_share_report
    share_report = get_share_report()
    SHARE_ENABLED = True
except Exception as e:
    print(f"Share disabled: {e}")
    SHARE_ENABLED = False

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('PH_MAX_CONTENT_MB', '16')) * 1024 * 1024
app.config['JSON_SORT_KEYS'] = False

# Behind Render/Heroku/nginx every request otherwise carries the *router's* IP,
# which collapses all users into one rate-limit bucket. Opt in explicitly so a
# direct-exposure deployment cannot be spoofed with a forged X-Forwarded-For.
if os.environ.get('PH_TRUST_PROXY', '').lower() in {'1', 'true', 'yes'}:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=os.environ.get('PH_LIMITER_STORAGE', 'memory://')
)


def _internal_error(exc, status=500):
    """
    Log the real exception, return an opaque one.

    Returning ``str(e)`` to the client (as 31 handlers used to) leaks absolute
    paths, library internals and sometimes request content. The correlation id
    is what an analyst should quote in a bug report.

    Werkzeug HTTP errors raised *inside* a view (e.g. 413 from an oversized
    body, 405) are re-emitted as their real status in JSON rather than being
    flattened into a 500.
    """
    if isinstance(exc, HTTPException):
        return jsonify({'success': False, 'error': exc.description}), exc.code or status
    ref = uuid.uuid4().hex[:12]
    logger.exception("request failed (ref=%s): %s", ref, exc)
    return jsonify({'success': False, 'error': 'Internal error', 'ref': ref}), status



def json_body():
    """Return the JSON request body as a dict, or None if invalid/absent."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def invalid_json():
    return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400


_VISITOR_RE = re.compile(r'^[0-9a-f]{32}$')


@app.before_request
def _assign_visitor():
    """Give every browser a stable anonymous id so scan history is private per visitor."""
    vid = request.cookies.get('phtect_vid', '')
    if not _VISITOR_RE.match(vid or ''):
        vid = uuid.uuid4().hex
        g.new_visitor_id = vid
    g.visitor_id = vid
    g.owner = hashlib.sha256(vid.encode()).hexdigest()[:16]


@app.after_request
def _harden_response(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://s.wordpress.com; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")
    if request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if getattr(g, 'new_visitor_id', None):
        response.set_cookie('phtect_vid', g.new_visitor_id, max_age=365 * 24 * 3600,
                            httponly=True, samesite='Lax', secure=request.is_secure)
    return response

# API Keys from environment variables
GOOGLE_SAFE_BROWSING_KEY = os.environ.get('GOOGLE_SAFE_BROWSING_KEY')
VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY')
ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY')

scan_history = ScanHistory()
attachment_analyzer_instance = get_attachment_analyzer()
webhook_alerter = get_webhook_alerter()
threat_feed = ThreatFeed()
header_analyzer = EmailHeaderAnalyzer()
if REPORTS_ENABLED: report_generator = PhishingReportGenerator()

# ============================================
# EMAIL ANALYSIS
# ============================================
def check_live_url_safety(body):
    """Cheap pre-pass over links inside an email body.

    Every fetch goes through security_utils (validated, no redirects followed,
    no TLS bypass) — this used to call ``requests.head`` directly, which was
    both an SSRF TOCTOU and a second, divergent networking stack.
    """
    danger_score, reasons, urls = 0, [], []
    found = re.findall(r'http[s]?://[^\s<>"]+', body)
    for url in found[:3]:
        urls.append(url)
        domain = (urlparse(url).hostname or '').lower()
        for p in ['phishing', 'scam', 'verify-', 'account-', 'login-', 'secure-']:
            if p in url.lower():
                danger_score += 15
                reasons.append(f"Suspicious pattern in URL: {p}")
        fetched = safe_fetch_head(url, timeout=5)
        if not fetched['success']:
            reasons.append(f"Embedded link not fetched ({fetched['error']})")
            continue
        if fetched['status_code'] in (301, 302, 303, 307, 308):
            target = urlparse(fetched['location']).hostname or ''
            if target and target.lower() != domain:
                danger_score += 25
                reasons.append(f"Redirects to a different domain ({target})")
    return danger_score, reasons, urls

from ml_model import PhishingMLModel
ml_model = PhishingMLModel()

from url_ml_model import URLPhishingMLModel
url_ml_model = URLPhishingMLModel()

from prevention_tools import PreventionExporter
prevention_exporter = PreventionExporter()

def analyze_email(subject, sender, body):
    score, reasons = 0, []
    for word in ["urgent","winner","verify","suspended","confirm","security","password","login"]:
        if word in subject.lower(): score += 12; reasons.append(f"'{word}' in subject")
        if word in body.lower(): score += 6; reasons.append(f"'{word}' in body")
    for company in ["bank","paypal","amazon","microsoft","apple"]:
        if company in sender.lower():
            for free in sorted(FREE_PROVIDERS):
                if free in sender.lower(): score += 35; reasons.append(f"Claims {company} but uses {free}")
    url_score, url_reasons, urls = check_live_url_safety(body)
    score += url_score; reasons.extend(url_reasons)

    # Embedded links go through the one shared fusion engine, so a link that
    # scores CRITICAL in the extension scores CRITICAL inside an email too.
    link_verdicts = []
    for u in urls:
        u_prob, _u_conf, u_factors, _ = url_ml_model.predict(u)
        verdict = scoring.fuse_url(u, ml_prob=u_prob, ml_factors=u_factors)
        link_verdicts.append(verdict)
        if verdict['score'] >= 40:
            score = max(score, round(verdict['score'] * 0.85))
            reasons.append(f"Embedded link risk {verdict['score']}/100: {u[:60]}")
            reasons.extend(verdict['reasons'][:2])

    ml_prob, ml_conf = ml_model.predict(subject, body)
    if ml_prob > 60: score += int(ml_prob * 0.3)

    # BEC / payment-fraud intent lane (no-link phishing)
    bec = analyze_bec(sender, subject, body)
    if bec['score'] >= 70:
        score = max(score, bec['score'])
    elif bec['score'] >= 50:
        score += 25
    elif bec['score'] >= 30:
        score += 12
    if bec['score'] >= 30:
        reasons.extend(f"BEC indicator: {s}" for s in bec['signal_texts'])

    return min(score, 100), list(set(reasons)), ml_prob, ml_conf, urls, bec

# ============================================
# ROUTES
# ============================================
@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'), 'favicon.ico',
                               mimetype='image/vnd.microsoft.icon', max_age=86400)


@app.route('/')
def home():
    return render_template('landing.html')

@app.route('/app')
def dashboard():
    return render_template('index.html')

@limiter.limit("30 per hour")
@app.route('/analyze', methods=['POST'])
def analyze_email_route():
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400
        sender  = str(d.get('sender',  '') or '').strip()[:200]
        subject = str(d.get('subject', '') or '').strip()[:300]
        body    = str(d.get('body',    '') or '').strip()[:10000]
        if not sender or not subject:
            return jsonify({'success': False, 'error': 'Provide sender and subject'}), 400
        score, reasons, ml_prob, ml_conf, urls, bec = analyze_email(subject, sender, body)
        
        if score >= 80: level, color, icon, advice = "CRITICAL", "#991b1b", "🚨", "Extreme danger"
        elif score >= 60: level, color, icon, advice = "HIGH RISK", "#dc2626", "⚠️", "High threat"
        elif score >= 40: level, color, icon, advice = "MEDIUM", "#d97706", "⚡", "Suspicious"
        elif score >= 20: level, color, icon, advice = "LOW-MEDIUM", "#0891b2", "💡", "Minor concerns"
        else: level, color, icon, advice = "LOW", "#10b981", "✅", "Appears safe"
        
        result = {'success': True, 'danger_score': score, 'risk_level': level, 'risk_color': color, 'risk_icon': icon,
                  'advice': advice, 'reasons': reasons, 'ml_probability': ml_prob, 'ml_confidence': ml_conf,
                  'bec_score': bec['score'], 'bec_level': bec['level'], 'bec_signals': bec['signal_texts'],
                  'extracted_urls': urls, 'sender': sender, 'subject': subject, 'timestamp': datetime.datetime.now().isoformat()}
        scan_history.add_scan('email', f"{sender[:30]} - {subject[:30]}", result, owner=g.owner)
        case_id = record_case('email', f"{sender[:80]} | {subject[:80]}", result,
                              iocs=urls)
        if case_id:
            result['case_id'] = case_id
        return jsonify(result)
    except Exception as e: return _internal_error(e)

@limiter.limit("20 per hour")
@app.route('/analyze-url', methods=['POST'])
def analyze_url_route():
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400
        url = str(d.get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide a URL'}), 400
        if not url.startswith('http'):
            url = 'https://' + url
        if len(url) > 2000:
            return jsonify({'success': False, 'error': 'URL too long'}), 400
        if not url.startswith('http'): url = 'https://' + url
        
        # Basic analysis
        results = analyze_url_comprehensive(url, GOOGLE_SAFE_BROWSING_KEY)
        score = results['overall_risk_score']

        # Fuse ML + deterministic identity through the shared scoring engine
        ml_prob, ml_conf, ml_factors, ml_features = url_ml_model.predict(url)
        signals = {}
        if results.get('threat_check', {}).get('is_malicious'):
            signals['THREAT_FEED_HIT'] = 'Listed in an external threat database'
        fused = scoring.fuse_url(url, ml_prob=ml_prob, ml_factors=ml_factors,
                                 signals=signals)
        identity = fused['identity']
        score = min(max(score, fused['score']), 100)
        results['all_risk_factors'] = list(dict.fromkeys(
            results['all_risk_factors'] + fused['reasons']))
        results['evidence'] = fused['evidence']
        results['explain'] = scoring.explain(fused)
        
        # Enhanced analysis with APIs if available
        api_results = None
        if API_INTEGRATIONS_ENABLED and threat_intel:
            try:
                api_results = threat_intel.full_url_check(url)
                
                # Boost score if APIs found threats
                if api_results.get('overall_threat_score', 0) > score:
                    score = api_results['overall_threat_score']
                
                # Add API threats to reasons
                for threat in api_results.get('threats_found', []):
                    results['all_risk_factors'].append(threat)
                    
            except Exception as e:
                print(f"API check failed: {e}")
        
        if score >= 80: color, icon = "#991b1b", "🚨"
        elif score >= 60: color, icon = "#dc2626", "⚠️"
        elif score >= 40: color, icon = "#ea580c", "🔴"
        elif score >= 20: color, icon = "#d97706", "💡"
        else: color, icon = "#10b981", "✅"
        
        # Determine risk level
        if score >= 80: risk_level = "CRITICAL"
        elif score >= 60: risk_level = "HIGH RISK"
        elif score >= 40: risk_level = "MEDIUM"
        elif score >= 20: risk_level = "LOW"
        else: risk_level = "SAFE"
        
        summary = results['summary']
        if score >= 60 and results.get('overall_risk_score', 0) < 60:
            summary = ('Elevated by AI/identity analysis: this URL strongly resembles credential '
                       'phishing even where infrastructure checks were inconclusive. Do not enter credentials.')
        response = {'success': True, 'url': url, 'danger_score': score, 'risk_level': risk_level,
                   'risk_color': color, 'risk_icon': icon, 'summary': summary, 'reasons': results['all_risk_factors'],
                   'ml_probability': ml_prob, 'ml_confidence': ml_conf, 'ml_factors': ml_factors,
                   'identity_score': identity['score'], 'identity': identity,
                   'domain_info': results['domain_info'], 'ssl_info': results['ssl_info'], 'redirect_info': results['redirect_info'],
                   'dns_info': results['dns_info'], 'content_info': results['content_info'], 'timestamp': results['timestamp']}
        
        # Add API results if available
        if api_results:
            response['api_results'] = {
                'apis_checked': api_results.get('apis_checked', []),
                'threats_found': api_results.get('threats_found', []),
                'details': api_results.get('details', {})
            }
        
        response['evidence'] = results.get('evidence', [])
        response['explain'] = results.get('explain', '')
        scan_history.add_scan('url', url[:100], response, owner=g.owner)
        case_id = record_case('url', url, response, iocs=[url])
        if case_id:
            response['case_id'] = case_id
        return jsonify(response)
    except Exception as e: return _internal_error(e)

@app.route('/quick-url-check', methods=['POST'])
@limiter.limit("60 per hour")
def quick_check():
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        url = str(d.get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide a URL'}), 400
        if not url.startswith('http'):
            url = 'https://' + url
        parsed = urlparse(url)
        domain = (parsed.hostname or '').lower()

        ml_prob, _ml_conf, ml_factors, _f = url_ml_model.predict(url)
        signals = {}
        probe_notes = []

        ok, reason, _h, _ips = validate_public_url(url)
        if not ok:
            # Never probe internal targets; a non-public destination is itself a red flag
            if 'non-public' in reason or 'Non-standard port' in reason:
                signals['NON_PUBLIC_TARGET'] = True
            else:
                probe_notes.append(f'Live probe skipped: {reason}')
        else:
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=5) as s:
                    with ctx.wrap_socket(s, server_hostname=domain):
                        pass
            except Exception:
                signals['NO_TLS'] = 'No valid TLS certificate on port 443'

        fused = scoring.fuse_url(url, ml_prob=ml_prob, ml_factors=ml_factors,
                                 signals=signals)
        score = fused['score']
        findings = fused['reasons'] + probe_notes
        verdict = "SUSPICIOUS" if score >= 50 else "CAUTION" if score >= 25 else "LIKELY SAFE"
        color = "#dc2626" if score >= 50 else "#d97706" if score >= 25 else "#10b981"
        return jsonify({'success': True, 'url': url, 'verdict': verdict, 'risk_score': score,
                        'color': color, 'findings': list(dict.fromkeys(findings)),
                        'level': fused['level'], 'action': fused['action'],
                        'evidence': fused['evidence'],
                        'ml_probability': ml_prob,
                        'identity_score': fused['identity_score'],
                        'note': 'Use full analysis for details'})
    except Exception as e: return _internal_error(e)

@app.route('/bulk-url-check', methods=['POST'])
@limiter.limit("6 per hour")
def bulk_check():
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        urls = d.get('urls', [])
        if not isinstance(urls, list):
            return jsonify({'success': False, 'error': 'Provide urls as a list'}), 400
        results = []
        for raw_url in urls[:10]:
            url = str(raw_url or '').strip()[:2000]
            if not url: continue
            if not url.startswith('http'): url = 'https://' + url
            try:
                r = analyze_url_comprehensive(url, GOOGLE_SAFE_BROWSING_KEY)
                ml_prob, _c, ml_factors, _feat = url_ml_model.predict(url)
                fused = scoring.fuse_url(url, ml_prob=ml_prob, ml_factors=ml_factors)
                # Infrastructure heuristics are additive here (bulk is a triage
                # sweep), but capped so the message cannot outrun the ML lane.
                score = min(max(fused['score'], r['overall_risk_score']), 100)
                results.append({'url': url, 'risk_score': score,
                                'risk_level': scoring.level_for(score),
                                'ml_probability': ml_prob,
                                'identity_score': fused['identity_score'],
                                'evidence': fused['evidence'], 'success': True})
            except Exception:
                logger.warning('bulk check failed for %s', url, exc_info=True)
                results.append({'url': url, 'success': False, 'error': 'Failed'})
        return jsonify({'success': True, 'results': results})
    except Exception as e: return _internal_error(e)

@app.route('/expand-url', methods=['POST'])
@limiter.limit("30 per hour")
def expand_url():
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        url = str(d.get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide a URL'}), 400
        if not url.startswith('http'): url = 'https://' + url
        from urllib.parse import urljoin
        chain, current, error = [], url, None
        seen = set()
        for _ in range(10):
            if current in seen:
                error = 'Redirect loop detected'
                break
            seen.add(current)
            ok, reason, _h, _ips = validate_public_url(current)
            if not ok:
                error = f'Stopped: {reason}'
                break
            try:
                r = requests.head(current, allow_redirects=False, timeout=5)
                if r.status_code in (403, 405, 501):  # some hosts reject HEAD
                    r = requests.get(current, allow_redirects=False, timeout=5, stream=True)
                    r.close()
            except Exception as e:
                error = f'Could not fetch: {str(e)[:120]}'
                break
            chain.append({'url': current, 'status': r.status_code})
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get('Location', '')
                if not loc: break
                current = urljoin(current, loc)
            else:
                break
        return jsonify({'success': True, 'original_url': url, 'final_url': current,
                        'redirect_count': max(0, len(chain) - 1), 'chain': chain, 'error': error})
    except Exception as e: return _internal_error(e)

@app.route('/scan-qr', methods=['POST'])
@limiter.limit("30 per hour")
def scan_qr():
    if not QR_ENABLED: return jsonify({'success': False, 'error': 'QR scanning unavailable'}), 400
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        img = d.get('image', '')
        if not isinstance(img, str) or not img:
            return jsonify({'success': False, 'error': 'Provide a QR image'}), 400
        result = qr_scanner.decode_qr_from_base64(img)
        # Quishing chain: immediately assess any decoded URL with ML + identity
        if result.get('success'):
            for item in result.get('results', []):
                if item.get('is_url'):
                    ml_prob, _c, _f, _feat = url_ml_model.predict(item['data'])
                    item['url_assessment'] = {
                        'ml_probability': ml_prob,
                        'identity': analyze_identity(item['data']),
                    }
                    item['url_assessment']['combined_score'] = max(
                        ml_prob, item['url_assessment']['identity']['score'])
        return jsonify(result)
    except Exception as e: return _internal_error(e)

@app.route('/analyze-headers', methods=['POST'])
def analyze_headers():
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400
        headers = str(d.get('headers', '') or '').strip()[:50000]
        if not headers:
            return jsonify({'success': False, 'error': 'Provide email headers'}), 400
        return jsonify(header_analyzer.analyze_headers(headers))
    except Exception as e: return _internal_error(e)

@app.route('/generate-report', methods=['POST'])
@limiter.limit("30 per hour")
def generate_report():
    if not REPORTS_ENABLED: return jsonify({'success': False, 'error': 'PDF reports unavailable'}), 400
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        data = d.get('data')
        if not isinstance(data, dict):
            return jsonify({'success': False, 'error': 'Provide report data'}), 400
        pdf = report_generator.generate_email_report(data) if d.get('type') == 'email' else report_generator.generate_url_report(data)
        return send_file(pdf, mimetype='application/pdf', as_attachment=True, download_name=f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf")
    except Exception as e: return _internal_error(e)

@app.route('/history')
def get_history():
    try:
        limit = max(1, min(request.args.get('limit', 20, type=int) or 20, 100))
        return jsonify({'success': True,
                        'scans': scan_history.get_recent_scans(limit=limit, scan_type=request.args.get('type'), owner=g.owner),
                        'stats': scan_history.get_stats(owner=g.owner)})
    except Exception as e: return _internal_error(e)

@app.route('/history/search')
def search_history():
    return jsonify({'success': True, 'results': scan_history.search_scans(request.args.get('q', ''), owner=g.owner)})

@app.route('/history/clear', methods=['POST'])
def clear_history():
    scan_history.clear_history(owner=g.owner)
    return jsonify({'success': True})

@app.route('/threat-feed')
def get_threat_feed():
    return jsonify({'success': True, 'feed': threat_feed.get_combined_feed(limit=30)})

@app.route('/learning/tips')
def get_tips(): return jsonify({'success': True, 'tips': LearningCenter.get_phishing_tips()})

@app.route('/learning/types')
def get_types(): return jsonify({'success': True, 'types': LearningCenter.get_common_phishing_types()})

@app.route('/learning/actions')
def get_actions(): return jsonify({'success': True, 'actions': LearningCenter.get_what_to_do()})

@app.route('/feedback', methods=['POST'])
def feedback():
    d = json_body()
    if d is None:
        return invalid_json()
    ml_model.learn(str(d.get('subject', '') or '')[:300], str(d.get('body', '') or '')[:5000],
                   bool(d.get('is_phishing', False)))
    return jsonify({'success': True, 'note': 'Correction stored for the next model retrain'})

@app.route('/features')
def features():
    enabled_apis = []
    if API_INTEGRATIONS_ENABLED and threat_intel:
        enabled_apis = threat_intel.get_enabled_apis()
    
    return jsonify({
        'success': True,
        'features': {
            'pdf_reports': REPORTS_ENABLED,
            'qr_scanner': QR_ENABLED,
            'screenshots': SCREENSHOT_ENABLED,
            'sharing': SHARE_ENABLED,
            'api_integrations': API_INTEGRATIONS_ENABLED
        },
        'apis': enabled_apis
    })

# ============================================
# API INTEGRATION ROUTES
# ============================================
@app.route('/api/virustotal', methods=['POST'])
def check_virustotal():
    """Check URL with VirusTotal"""
    if not API_INTEGRATIONS_ENABLED or not threat_intel:
        return jsonify({'success': False, 'error': 'API integrations not available'}), 400
    
    try:
        url = str((json_body() or {}).get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        result = threat_intel.virustotal.scan_url(url)
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/api/google-safe-browsing', methods=['POST'])
def check_google_safe_browsing():
    """Check URL with Google Safe Browsing"""
    if not API_INTEGRATIONS_ENABLED or not threat_intel:
        return jsonify({'success': False, 'error': 'API integrations not available'}), 400
    
    try:
        url = str((json_body() or {}).get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        result = threat_intel.google.check_url(url)
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/api/abuseipdb', methods=['POST'])
def check_abuseipdb():
    """Check IP with AbuseIPDB"""
    if not API_INTEGRATIONS_ENABLED or not threat_intel:
        return jsonify({'success': False, 'error': 'API integrations not available'}), 400
    
    try:
        data = json_body() or {}
        ip = str(data.get('ip', '') or '').strip()[:100]
        url = str(data.get('url', '') or '').strip()[:2000]
        
        if ip:
            result = threat_intel.abuseipdb.check_ip(ip)
        elif url:
            result = threat_intel.abuseipdb.check_url_ip(url)
        else:
            return jsonify({'success': False, 'error': 'Provide IP or URL'}), 400
        
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@limiter.limit("10 per hour")
@app.route('/api/full-threat-check', methods=['POST'])
def full_threat_check():
    """Run URL through all threat intelligence APIs"""
    if not API_INTEGRATIONS_ENABLED or not threat_intel:
        return jsonify({'success': False, 'error': 'API integrations not available'}), 400
    
    try:
        url = str((json_body() or {}).get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        if not url.startswith('http'):
            url = 'https://' + url
        
        result = threat_intel.full_url_check(url)
        result['success'] = True
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/api/status')
def api_status():
    """Get status of all API integrations"""
    status = {
        'virustotal': {'enabled': False, 'name': 'VirusTotal'},
        'google_safe_browsing': {'enabled': False, 'name': 'Google Safe Browsing'},
        'abuseipdb': {'enabled': False, 'name': 'AbuseIPDB'}
    }
    
    if API_INTEGRATIONS_ENABLED and threat_intel:
        status['virustotal']['enabled'] = threat_intel.virustotal.enabled
        status['google_safe_browsing']['enabled'] = threat_intel.google.enabled
        status['abuseipdb']['enabled'] = threat_intel.abuseipdb.enabled
    
    return jsonify({'success': True, 'apis': status})

# ============================================
# SCREENSHOT ROUTES
# ============================================
@app.route('/screenshot', methods=['POST'])
def capture_screenshot():
    if not SCREENSHOT_ENABLED:
        return jsonify({'success': False, 'error': 'Screenshots unavailable'}), 400
    try:
        url = str((json_body() or {}).get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        # Safety check first
        safety = screenshot_capture.analyze_screenshot_safety(url)
        result = screenshot_capture.capture(url)
        result['safety'] = safety
        
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/screenshot/thumbnail')
def get_thumbnail():
    if not SCREENSHOT_ENABLED:
        return jsonify({'success': False, 'error': 'Screenshots unavailable'}), 400
    try:
        url = request.args.get('url', '').strip()
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        thumbnail_url = screenshot_capture.get_thumbnail_url(url)
        return jsonify({'success': True, 'thumbnail_url': thumbnail_url})
    except Exception as e:
        return _internal_error(e)

# ============================================
# SHARE & REPORT ROUTES
# ============================================
@app.route('/share', methods=['POST'])
def create_share():
    if not SHARE_ENABLED:
        return jsonify({'success': False, 'error': 'Sharing unavailable'}), 400
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        report_type = str(d.get('type', 'url') or 'url')[:20]
        data = d.get('data', {})
        if not isinstance(data, dict) or len(json.dumps(data, default=str)) > 100_000:
            return jsonify({'success': False, 'error': 'Invalid or oversized report data'}), 400
        
        result = share_report.save_report(report_type, data)
        
        # Generate share text
        base_url = request.host_url.rstrip('/')
        share_text = share_report.generate_share_text(report_type, data, base_url)
        
        result['share_text'] = share_text
        result['twitter_url'] = share_report.generate_twitter_share_url(share_text[:200])
        result['email_url'] = share_report.generate_email_share_url(
            'Phishing Analysis Report',
            share_text
        )
        
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/share/<report_id>')
def get_shared_report(report_id):
    if not SHARE_ENABLED:
        return jsonify({'success': False, 'error': 'Sharing unavailable'}), 400
    try:
        result = share_report.get_report(report_id)
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)

@app.route('/report-phishing', methods=['POST'])
def report_phishing():
    """Get links to report a URL to various security services"""
    try:
        url = str((json_body() or {}).get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide URL'}), 400
        
        if SHARE_ENABLED:
            report_urls = share_report.get_all_report_urls(url)
        else:
            from urllib.parse import quote
            encoded_url = quote(url)
            report_urls = {
                'google_safe_browsing': f'https://safebrowsing.google.com/safebrowsing/report_phish/?url={encoded_url}',
                'phishtank': 'https://phishtank.org/add_web_phish.php',
                'microsoft': 'https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site',
            }
        
        return jsonify({'success': True, 'report_urls': report_urls})
    except Exception as e:
        return _internal_error(e)

@app.errorhandler(404)
def not_found(e):
    if request.path.startswith('/api') or request.is_json:
        return jsonify({'success': False, 'error': 'Endpoint not found'}), 404
    return render_template('landing.html'), 404

@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'success': False, 'error': 'Too many requests. Please slow down and try again shortly.'}), 429


@app.errorhandler(413)
def payload_too_large(e):
    limit_mb = os.environ.get('PH_MAX_CONTENT_MB', '16')
    return jsonify({'success': False,
                    'error': f'Payload too large (limit {limit_mb} MB)'}), 413


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({'success': False, 'error': 'Method not allowed'}), 405

@app.errorhandler(500)
def server_error(e):
    if request.path.startswith('/api') or request.is_json:
        return jsonify({'success': False, 'error': 'Internal server error'}), 500
    return render_template('landing.html'), 500

# ============================================================
# ATTACHMENT ANALYSIS
# ============================================================

@app.route('/analyze-attachment', methods=['POST'])
@limiter.limit("20 per hour")
def analyze_attachment():
    """Analyze an email attachment for phishing indicators."""
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400

        filename = str(d.get('filename', '') or '').strip()[:255]
        file_data = str(d.get('file_data', '') or '').strip()

        if not filename:
            return jsonify({'success': False, 'error': 'Provide a filename'}), 400
        if not file_data:
            return jsonify({'success': False, 'error': 'Provide file data'}), 400

        result = attachment_analyzer_instance.analyze_base64(filename, file_data)

        # Quishing chain: score URLs decoded from QR codes inside the file
        if result.get('success') and result.get('qr_codes'):
            worst = 0
            for qr_url in result['qr_codes']:
                if qr_url.startswith('http'):
                    ml_prob, _c, _f, _feat = url_ml_model.predict(qr_url)
                    worst = max(worst, ml_prob, analyze_identity(qr_url)['score'])
            if worst >= 70:
                result['risk_score'] = max(result.get('risk_score', 0), 88)
                result['risk_factors'].append(
                    f'QR destination is classified high-risk ({worst}% by URL AI/identity)')
                from attachment_analyzer import AttachmentAnalyzer as _AA  # keep level text in sync
                s = result['risk_score']
                result['risk_level'] = 'CRITICAL' if s >= 80 else 'HIGH' if s >= 60 else result['risk_level']
                if s >= 80:
                    result['summary'] = 'This attachment is highly suspicious and should not be opened.'

        # Save to history
        if result.get('success'):
            scan_history.add_scan('attachment', filename, {
                'danger_score': result.get('risk_score', 0),
                'risk_level': result.get('risk_level', 'unknown'),
                'reasons': result.get('risk_factors', []),
                'summary': result.get('summary', '')
            }, owner=g.owner)
            case_id = record_case('attachment', filename, {
                'score': result.get('risk_score', 0),
                'level': result.get('risk_level', 'unknown'),
                'summary': result.get('summary', ''),
                'reasons': result.get('risk_factors', []),
            }, iocs=result.get('extracted_urls') or result.get('qr_codes') or [])
            if case_id:
                result['case_id'] = case_id

        return jsonify(result)
    except Exception as e:
        return _internal_error(e)


# ── WEBHOOK ALERTS ───────────────────────────────────────────

@app.route('/webhook/test', methods=['POST'])
@limiter.limit("10 per hour")
def test_webhook():
    """Test a webhook URL by sending a test message."""
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400

        webhook_url = str(d.get('webhook_url', '') or '').strip()
        if not webhook_url:
            return jsonify({'success': False, 'error': 'Provide a webhook URL'}), 400
        if not webhook_url.startswith('https://'):
            return jsonify({'success': False, 'error': 'Webhook URL must start with https://'}), 400
        _ok, _reason, _h, _ips = validate_public_url(webhook_url, require_https=True)
        if not _ok:
            return jsonify({'success': False, 'error': f'Webhook URL rejected: {_reason}'}), 400

        result = webhook_alerter.test_webhook(webhook_url)
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)


@app.route('/webhook/alert', methods=['POST'])
@limiter.limit("30 per hour")
def send_webhook_alert():
    """Send a threat alert to a webhook URL."""
    try:
        d = request.get_json(silent=True)
        if not d:
            return jsonify({'success': False, 'error': 'Invalid JSON body'}), 400

        webhook_url = str(d.get('webhook_url', '') or '').strip()
        scan_type   = str(d.get('scan_type', 'unknown') or 'unknown').strip()
        target      = str(d.get('target', '') or '').strip()[:200]
        risk_level  = str(d.get('risk_level', '') or '').strip()
        risk_score  = int(d.get('risk_score', 0) or 0)
        risk_factors = d.get('risk_factors', [])

        if not webhook_url:
            return jsonify({'success': False, 'error': 'Provide a webhook URL'}), 400
        if not webhook_url.startswith('https://'):
            return jsonify({'success': False, 'error': 'Webhook URL must start with https://'}), 400
        _ok, _reason, _h, _ips = validate_public_url(webhook_url, require_https=True)
        if not _ok:
            return jsonify({'success': False, 'error': f'Webhook URL rejected: {_reason}'}), 400

        result = webhook_alerter.send_slack_alert(
            webhook_url, scan_type, target,
            risk_level, risk_score, risk_factors
        )
        return jsonify(result)
    except Exception as e:
        return _internal_error(e)


# ============================================
# PREVENTION & NETWORK DEFENSE EXPORTS
# ============================================
_DEMO_INDICATORS = [
    'http://login-verification-paypal-account.xyz',
    'http://paypal-verification-secure-portal.com',
    'http://accounts.google.com.security-alerts-review.top',
    '185.220.101.5',
    '198.51.100.12',
]


def _export_items():
    """Indicators for an export: explicit POST targets, else this visitor's
    real high-risk scan history. Demo indicators only when ?demo=1."""
    if request.method == 'POST':
        d = json_body() or {}
        targets = d.get('targets', [])
        if isinstance(targets, list) and targets:
            return [str(t)[:500] for t in targets[:200]]
    recent = scan_history.get_recent_scans(limit=100, owner=g.owner)
    items = [s.get('target', '') for s in recent
             if s.get('type') == 'url' and (s.get('risk_score') or 0) >= 40]
    if not items and request.args.get('demo') == '1':
        items = list(_DEMO_INDICATORS)
    return items


def _download(content, filename, mimetype="text/plain"):
    return Response(content, mimetype=mimetype,
                    headers={"Content-Disposition": f"attachment;filename={filename}"})


@app.route('/api/ml-url-predict', methods=['POST'])
@limiter.limit("60 per hour")
def api_ml_url_predict():
    """Predict phishing probability using the URL ML model + identity engine."""
    try:
        d = json_body() or {}
        url = str(d.get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide a URL'}), 400
        prob, conf, factors, features = url_ml_model.predict(url)
        identity = analyze_identity(url)
        return jsonify({
            'success': True,
            'url': url,
            'probability': prob,
            'confidence': conf,
            'risk_factors': factors,
            'features': features,
            'identity_score': identity['score'],
            'identity': identity,
            'combined_score': max(prob, identity['score']),
        })
    except Exception as e:
        return _internal_error(e)



# ============================================
# BROWSER EXTENSION API (Ph-tect Guard v3)
# Privacy contract: these endpoints analyse what the extension sends
# (one opened email / one page's link list) and return a verdict.
# Email bodies and page text are NEVER written to scan history.
# ============================================

def _ext_level(score):
    """Kept for API compatibility — the bands now live in scoring.py only."""
    return scoring.level_for(score)


def _ext_link_verdict(url):
    """Fast ML + identity verdict for one URL (no network probing).

    Delegates to :func:`scoring.fuse_url` so the extension, the dashboard and
    the email lane can never disagree about the same link.
    """
    url = str(url or '').strip()[:2000]
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    ml_prob, _conf, ml_factors, _f = url_ml_model.predict(url)
    verdict = scoring.fuse_url(url, ml_prob=ml_prob, ml_factors=ml_factors)
    verdict['reasons'] = verdict['reasons'][:4]
    return verdict


@app.route('/api/extension/link-check', methods=['POST'])
@limiter.limit('300 per hour', override_defaults=True)
def ext_link_check():
    """Batch-score up to 50 links found on a page (extension page guard)."""
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        urls = d.get('urls', [])
        if not isinstance(urls, list):
            return jsonify({'success': False, 'error': 'Provide urls as a list'}), 400
        results = []
        for raw in urls[:50]:
            u = str(raw or '').strip()
            if u.startswith(('http://', 'https://')):
                results.append(_ext_link_verdict(u))
        return jsonify({'success': True, 'results': results})
    except Exception as e:
        return _internal_error(e)


@app.route('/api/extension/email-check', methods=['POST'])
@limiter.limit('300 per hour', override_defaults=True)
def ext_email_check():
    """Verdict for ONE opened webmail message read from the page DOM.

    The extension sends only the opened message (sender/subject/body/links).
    Nothing is persisted server-side by this endpoint.
    """
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        sender = str(d.get('sender', '') or '').strip()[:300] or 'unknown'
        subject = str(d.get('subject', '') or '').strip()[:300]
        body = str(d.get('body', '') or '').strip()[:10000]
        if not subject and not body:
            return jsonify({'success': False, 'error': 'Provide subject or body'}), 400

        score, reasons, ml_prob, ml_conf, _urls, bec = analyze_email(subject, sender, body)
        reasons = list(reasons)

        # Display-name spoofing: "PayPal Security <x@random.xyz>"
        from identity import OFFICIAL_DOMAINS, registrable_domain
        m = re.search(r'[\w.+-]+@([\w-]+(?:\.[\w-]+)+)', sender)
        sender_domain = registrable_domain(m.group(1).lower()) if m else ''
        display = re.sub(r'<[^>]*>', '', sender).lower()
        for brand, officials in OFFICIAL_DOMAINS.items():
            if brand in display and sender_domain and sender_domain not in officials:
                score = max(score, 70)
                reasons.append(f"Sender name claims '{brand}' but the address domain is {sender_domain}")
                break

        # Per-link verdicts for the actual anchor hrefs seen in the DOM
        link_verdicts, worst = [], 0
        for item in (d.get('links') or [])[:25]:
            if isinstance(item, dict):
                href, text = str(item.get('href', '')), str(item.get('text', ''))[:120]
            else:
                href, text = str(item), ''
            href = href.strip()
            if not href.startswith(('http://', 'https://')):
                continue
            v = _ext_link_verdict(href)
            # Anchor-text deception: text shows a trusted domain, href goes elsewhere
            tm = re.search(r'([a-z0-9-]+(?:\.[a-z0-9-]+)+)', text.lower())
            if tm and re.search(r'\.[a-z]{2,}$', tm.group(1)) and registrable_domain(tm.group(1)) != registrable_domain(urlparse(href).hostname or ''):
                v['score'] = max(v['score'], 75)
                v['level'] = _ext_level(v['score'])
                v['reasons'].append(f"Link text shows {tm.group(1)} but really goes to {urlparse(href).hostname}")
            v['text'] = text
            worst = max(worst, v['score'])
            link_verdicts.append(v)
        if worst >= 80:
            score = max(score, 80)
            reasons.append('Contains a link classified CRITICAL by URL AI/identity')
        elif worst >= 60:
            score = max(score, 65)
            reasons.append('Contains a high-risk link')

        score = min(score, 100)
        verdict = 'PHISHING' if score >= 60 else 'SUSPICIOUS' if score >= 35 else 'SAFE'
        recommendation = (
            'Do not click links or open attachments in this email. Verify via the official app/website typed by hand.'
            if verdict == 'PHISHING' else
            'Be careful: double-check the sender address and hover every link before clicking.'
            if verdict == 'SUSPICIOUS' else
            'No strong phishing signals found. Stay alert for unexpected requests.')
        return jsonify({'success': True, 'danger_score': score, 'risk_level': _ext_level(score),
                        'verdict': verdict, 'reasons': list(dict.fromkeys(reasons))[:8],
                        'ml_probability': ml_prob, 'ml_confidence': ml_conf,
                        'bec_score': bec['score'], 'bec_level': bec['level'],
                        'link_verdicts': link_verdicts, 'recommendation': recommendation,
                        'stored': False})
    except Exception as e:
        return _internal_error(e)


@app.route('/api/extension/page-check', methods=['POST'])
@limiter.limit('300 per hour', override_defaults=True)
def ext_page_check():
    """Verdict for the page the user is ABOUT to interact with.

    Combines URL ML/identity with DOM signals collected by the content
    script (password forms, brand presentation, form destinations) so a
    cloned login page is caught before credentials are typed.
    """
    try:
        d = json_body()
        if d is None:
            return invalid_json()
        url = str(d.get('url', '') or '').strip()[:2000]
        if not url:
            return jsonify({'success': False, 'error': 'Provide a URL'}), 400
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        signals = d.get('signals') if isinstance(d.get('signals'), dict) else d
        title = str(d.get('title', '') or '')[:200].lower()

        base = _ext_link_verdict(url)
        score, reasons = base['score'], list(base['reasons'])
        from identity import OFFICIAL_DOMAINS, registrable_domain
        page_host = registrable_domain(urlparse(url).hostname or '')
        has_password = bool(signals.get('has_password_form'))
        form_host = registrable_domain(str(signals.get('form_action_host', '') or '').lower())
        brands = [str(b).lower()[:40] for b in (signals.get('brand_mentions') or [])][:10]

        for brand in brands:
            officials = OFFICIAL_DOMAINS.get(brand)
            if officials and page_host not in officials and has_password:
                score = max(score, 85)
                reasons.insert(0, f"Page presents '{brand}' branding and asks for a password, "
                                  f"but it is on {page_host} — not an official {brand} domain")
            elif officials and page_host not in officials and brand in title:
                score = max(score, 55)
                reasons.append(f"Page title/branding mentions '{brand}' on a non-official domain ({page_host})")
        if has_password and form_host and form_host != page_host:
            score = max(score, 75)
            reasons.append(f"Password form submits to a different domain ({form_host})")
        if has_password and url.startswith('http://'):
            score = max(score, 70)
            reasons.append('Password is requested over unencrypted HTTP')

        score = min(score, 100)
        action = 'block' if score >= 80 else 'warn' if score >= 50 else 'allow'
        return jsonify({'success': True, 'url': url, 'danger_score': score,
                        'risk_level': _ext_level(score), 'action': action,
                        'ml_probability': base['ml_probability'],
                        'identity_score': base['identity_score'],
                        'reasons': list(dict.fromkeys(reasons))[:8], 'stored': False})
    except Exception as e:
        return _internal_error(e)


# ============================================
# DETECTION-CONTENT EXPORTS (Sigma / YARA)
# Every export validates its indicators first and reports what it dropped, so
# a caller can never smuggle a quote/newline into a rule a sensor will load.
# ============================================
def _export_with_report(generator, filename, mimetype="text/plain"):
    items = _export_items()
    _domains, _ips, rejected = prevention_exporter.sanitize_indicators(items)
    body = generator(items)
    response = _download(body, filename, mimetype)
    response.headers["X-Ph-Tect-Indicators"] = str(len(_domains) + len(_ips))
    response.headers["X-Ph-Tect-Rejected"] = str(len(rejected))
    if rejected:
        logger.warning("export %s rejected %d invalid indicator(s): %s",
                       filename, len(rejected), rejected[:5])
    return response


@app.route('/export/sigma-rules', methods=['GET', 'POST'])
def export_sigma_rules():
    """Sigma detection rules (DNS / proxy / firewall logsources)."""
    try:
        return _export_with_report(prevention_exporter.generate_sigma_rules,
                                   "phtect_sigma.yml", "text/yaml")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/yara-rules', methods=['GET', 'POST'])
def export_yara_rules():
    """YARA rules for attachments, documents and decoded QR payloads."""
    try:
        return _export_with_report(prevention_exporter.generate_yara_rules,
                                   "phtect_indicators.yar")
    except Exception as e:
        return _internal_error(e)


# ============================================
# CASE FILES (incident lifecycle)
# ============================================
case_store = get_case_store()


def record_case(source, target, verdict, iocs=None, artifacts=None, notes=""):
    """Create a case for a high-risk finding and return its id (or None)."""
    if os.environ.get('PH_AUTO_CASE', '1').lower() in {'0', 'false', 'no'}:
        return None
    try:
        score = int(verdict.get('score') or verdict.get('danger_score') or 0)
        if score < int(os.environ.get('PH_CASE_THRESHOLD', '40')):
            return None
        case = case_store.create(source, target, verdict, iocs=iocs,
                                 artifacts=artifacts, notes=notes)
        return case.get('id')
    except Exception:
        logger.warning("could not persist case for %s", target, exc_info=True)
        return None


@app.route('/api/cases', methods=['GET', 'POST'])
def api_cases():
    """List cases (GET) or open one from a finished analysis (POST)."""
    try:
        if request.method == 'GET':
            limit = request.args.get('limit', 50, type=int) or 50
            return jsonify({'success': True, 'cases': case_store.list(limit=limit)})
        d = json_body()
        if d is None:
            return invalid_json()
        source = str(d.get('source', 'manual') or 'manual')[:32]
        target = str(d.get('target', '') or '').strip()[:500]
        if not target:
            return jsonify({'success': False, 'error': 'Provide a target'}), 400
        verdict = d.get('verdict') if isinstance(d.get('verdict'), dict) else {}
        iocs = d.get('iocs') if isinstance(d.get('iocs'), list) else []
        case = case_store.create(source, target, verdict, iocs=iocs,
                                 artifacts=d.get('artifacts') or [],
                                 notes=str(d.get('notes', '') or '')[:4000])
        return jsonify({'success': True, 'case': case})
    except Exception as e:
        return _internal_error(e)


@app.route('/api/cases/<case_id>', methods=['GET'])
def api_case(case_id):
    case = case_store.get(case_id)
    if not case:
        return jsonify({'success': False, 'error': 'Case not found'}), 404
    if request.args.get('format') == 'bundle':
        return jsonify({'success': True, 'bundle': case_store.export(case_id)})
    return jsonify({'success': True, 'case': case})


@app.route('/api/cases/<case_id>/action', methods=['POST'])
def api_case_action(case_id):
    d = json_body()
    if d is None:
        return invalid_json()
    action = str(d.get('action', '') or '').strip()
    if not action:
        return jsonify({'success': False, 'error': 'Provide an action'}), 400
    case = case_store.add_action(case_id, action)
    if not case:
        return jsonify({'success': False, 'error': 'Case not found'}), 404
    return jsonify({'success': True, 'case': case})


# ============================================
# QUALITY / SELF-DESCRIPTION
# ============================================
@app.route('/api/quality')
def api_quality():
    """Feedback-loop metrics: model/analyst agreement, verdict mix, evidence use."""
    try:
        scans = scan_history.get_recent_scans(limit=500)
        report = quality_metrics.summarise(email_model=ml_model, history=scans)
        report['success'] = True
        return jsonify(report)
    except Exception as e:
        return _internal_error(e)


@app.route('/api/capabilities')
def api_capabilities():
    """Machine-readable manifest so a SOC can integrate without reading code."""
    return jsonify({
        'success': True,
        'name': 'Ph-tect',
        'version': '4.0.0',
        'positioning': 'blue-team phishing triage: detection -> evidence -> containment -> detection content',
        'offensive_capability': False,
        'surfaces': {
            'email': '/analyze', 'url': '/analyze-url', 'quick': '/quick-url-check',
            'bulk': '/bulk-url-check', 'headers': '/analyze-headers',
            'attachment': '/analyze-attachment', 'qr': '/scan-qr',
            'extension': ['/api/extension/email-check', '/api/extension/page-check',
                          '/api/extension/link-check'],
        },
        'containment_exports': {
            'dns_sinkhole': '/export/dns-sinkhole', 'hosts': '/export/hosts-blocklist',
            'suricata': '/export/snort-rules', 'iptables': '/export/firewall-rules',
            'browser_dnr': '/export/browser-blocklist', 'stix': '/export/stix',
            'sigma': '/export/sigma-rules', 'yara': '/export/yara-rules',
        },
        'workflow': {'cases': '/api/cases', 'quality': '/api/quality'},
        'evidence_codes': sorted(scoring.EVIDENCE.keys()),
        'level_bands': {label: floor for floor, label in reversed(scoring.LEVEL_BANDS)},
        'limits': {'max_attachment_mb': 10, 'extension_links_per_request': 50,
                   'bulk_urls_per_request': 10},
    })


# ============================================
# DEMO PAGES (safe simulations for testing the extension & dashboard)
# ============================================
DEMO_MODE = os.environ.get('PH_DEMO_MODE', '1').lower() not in {'0', 'false', 'no'}


def _demo_page(template):
    """Render a simulation page that must never be indexed or cached as real."""
    response = make_response(render_template(template))
    response.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive'
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/demo/inbox')
def demo_inbox():
    if not DEMO_MODE:
        return jsonify({'success': False, 'error': 'Demo pages are disabled (PH_DEMO_MODE=0)'}), 404
    return _demo_page('demo_inbox.html')


@app.route('/demo/fake-login')
def demo_fake_login():
    """Clearly-labelled training simulation of a cloned login page.

    Serves a *non-functional* page: the form never submits, no field value is
    read or sent, and a permanent banner says so. It exists only so the
    extension's credential-harvesting detector can be demonstrated. Disable
    with PH_DEMO_MODE=0 on any host you care about.
    """
    if not DEMO_MODE:
        return jsonify({'success': False, 'error': 'Demo pages are disabled (PH_DEMO_MODE=0)'}), 404
    return _demo_page('demo_login.html')

@app.route('/export/dns-sinkhole', methods=['GET', 'POST'])
def export_dns_sinkhole():
    try:
        return _export_with_report(prevention_exporter.generate_dns_sinkhole,
                                   "phtect_dns_sinkhole.txt", "text/plain")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/hosts-blocklist', methods=['GET', 'POST'])
def export_hosts_blocklist():
    try:
        return _export_with_report(prevention_exporter.generate_hosts_blocklist,
                                   "hosts_blocklist.txt", "text/plain")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/snort-rules', methods=['GET', 'POST'])
def export_snort_rules():
    try:
        return _export_with_report(prevention_exporter.generate_snort_suricata_rules,
                                   "phtect_suricata.rules", "text/plain")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/firewall-rules', methods=['GET', 'POST'])
def export_firewall_rules():
    try:
        return _export_with_report(prevention_exporter.generate_firewall_rules,
                                   "block_threats_iptables.sh", "text/x-sh")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/browser-blocklist', methods=['GET', 'POST'])
def export_browser_blocklist():
    try:
        return _export_with_report(prevention_exporter.generate_browser_blocklist,
                                   "phtect_browser_blocklist.json", "application/json")
    except Exception as e:
        return _internal_error(e)


@app.route('/export/stix', methods=['GET', 'POST'])
def export_stix():
    try:
        return _export_with_report(prevention_exporter.generate_stix_bundle,
                                   "phtect_stix_bundle.json", "application/json")
    except Exception as e:
        return _internal_error(e)

if __name__ == '__main__':
    print("=" * 50)
    print("🛡️ PH-TECT v4.0 — blue-team phishing triage (no offensive capability)")
    print("=" * 50)
    print(f"📄 PDF Reports: {'✅' if REPORTS_ENABLED else '❌'}")
    print(f"📱 QR Scanner: {'✅' if QR_ENABLED else '❌'}")
    print(f"📸 Screenshots: {'✅' if SCREENSHOT_ENABLED else '❌'}")
    print(f"📤 Sharing: {'✅' if SHARE_ENABLED else '❌'}")
    print("-" * 50)
    print("🔌 API Integrations:")
    if API_INTEGRATIONS_ENABLED and threat_intel:
        print(f"   VirusTotal: {'✅' if threat_intel.virustotal.enabled else '❌ (add VIRUSTOTAL_API_KEY)'}")
        print(f"   Google Safe Browsing: {'✅' if threat_intel.google.enabled else '❌ (add GOOGLE_SAFE_BROWSING_KEY)'}")
        print(f"   AbuseIPDB: {'✅' if threat_intel.abuseipdb.enabled else '❌ (add ABUSEIPDB_API_KEY)'}")
    else:
        print("   ❌ API module not loaded")
    print("=" * 50)
    # Never default to the interactive debugger: `python app.py` used to expose
    # it on 0.0.0.0, which is remote code execution, not a convenience flag.
    debug = os.environ.get('FLASK_DEBUG', '').lower() in {'1', 'true', 'yes'}
    host = os.environ.get('PH_HOST', '127.0.0.1' if not debug else '0.0.0.0')
    app.run(debug=debug, host=host, port=int(os.environ.get('PORT', 5000)))
