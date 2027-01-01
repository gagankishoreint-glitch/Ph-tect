// Ph-tect dashboard logic (extracted from templates/index.html)
window.lastEmailAnalysis = null;
window.lastUrlAnalysis   = null;
let lastAnalyzedEmail    = null;
let qrImageData          = null;

// ── TABS ──────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    const id = tab.dataset.tab + '-tab';
    document.getElementById(id).classList.add('active');
    if (tab.dataset.tab === 'history') { loadHistory(); loadStats(); }
    if (tab.dataset.tab === 'history') loadLearningContent();
  });
});

// ── LOADING ───────────────────────────────────────────────────
function showLoading(msg='Analyzing...') {
  document.getElementById('loadingText').textContent = msg;
  document.getElementById('loadingOverlay').classList.add('show');
}
function hideLoading() { document.getElementById('loadingOverlay').classList.remove('show'); }

// ── RISK HELPERS ──────────────────────────────────────────────
function riskClass(score) {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'low';
  return 'safe';
}
function riskColor(score) {
  if (score >= 80) return 'var(--crit)';
  if (score >= 60) return 'var(--danger)';
  if (score >= 40) return 'var(--warn)';
  if (score >= 20) return '#0891b2';
  return 'var(--safe)';
}
function pillClass(level) {
  const l = (level||'').toLowerCase();
  if (l.includes('critical')) return 'pill-crit';
  if (l.includes('high'))     return 'pill-danger';
  if (l.includes('medium'))   return 'pill-warn';
  if (l.includes('safe') || l.includes('low')) return 'pill-safe';
  return 'pill-neutral';
}

// ── EMAIL ANALYSIS ────────────────────────────────────────────
document.getElementById('emailForm').addEventListener('submit', async e => {
  e.preventDefault();
  const sender  = document.getElementById('sender').value.trim();
  const subject = document.getElementById('subject').value.trim();
  const body    = document.getElementById('body').value.trim();
  if (!sender || !subject) return alert('Please provide sender and subject');
  showLoading('Analyzing email...');
  try {
    const res  = await fetch('/analyze', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({sender,subject,body}) });
    const data = await res.json();
    if (data.success) { window.lastEmailAnalysis = data; lastAnalyzedEmail = {subject,body}; displayEmailResult(data); }
    else alert('Error: ' + data.error);
  } catch(e) { alert('Failed to connect'); }
  finally { hideLoading(); }
});

function displayEmailResult(d) {
  const card = document.getElementById('emailResult');
  card.classList.add('show');
  const score = d.danger_score;
  const rc    = riskClass(score);
  document.getElementById('emailResultHeader').className = `result-header ${rc}`;
  document.getElementById('emailIcon').textContent  = d.risk_icon;
  document.getElementById('emailLevel').textContent = d.risk_level;
  document.getElementById('emailLevel').style.color = riskColor(score);
  document.getElementById('emailScore').textContent = score;
  document.getElementById('emailScore').style.color = riskColor(score);
  document.getElementById('emailAdvice').textContent = d.advice;

  const fl = document.getElementById('emailFindings'); fl.innerHTML = '';
  if (d.reasons?.length) {
    d.reasons.forEach(r => {
      const el = document.createElement('div');
      el.className = 'finding';
      el.innerHTML = `<div class="finding-dot ${score>=60?'red':''}"></div><span>${esc(r)}</span>`;
      fl.appendChild(el);
    });
  } else {
    fl.innerHTML = '<div class="finding"><span style="color:var(--safe)">✓ No suspicious indicators detected</span></div>';
  }

  const us = document.getElementById('emailUrlsSection');
  const ul = document.getElementById('emailUrls');
  if (d.extracted_urls?.length) {
    us.style.display = 'block'; ul.innerHTML = '';
    d.extracted_urls.forEach(u => {
      ul.innerHTML += `<div class="url-item"><span class="url-item-text">${esc(truncate(u,50))}</span><button class="btn btn-secondary btn-sm" onclick="analyzeUrlFromEmail('${esc(u)}')">Analyze</button></div>`;
    });
  } else { us.style.display = 'none'; }

  document.getElementById('emailMlProb').textContent = `${d.ml_probability}% (${d.ml_confidence})`;
  const becEl = document.getElementById('emailBecProb');
  if (becEl) becEl.textContent = (d.bec_score!==undefined) ? `${d.bec_score}% (${d.bec_level})` : '—';
  card.scrollIntoView({ behavior:'smooth', block:'nearest' });
  loadStats();
  maybeSendWebhookAlert('email', `${sender} — ${subject}`, d.risk_level, score, d.reasons||[]);
}

// ── URL ANALYSIS ──────────────────────────────────────────────
document.getElementById('urlForm').addEventListener('submit', async e => { e.preventDefault(); await analyzeUrl(false); });
document.getElementById('quickCheckBtn').addEventListener('click', () => analyzeUrl(true));

async function analyzeUrl(quick=false) {
  const url = document.getElementById('urlInput').value.trim();
  if (!url) return alert('Please enter a URL');
  showLoading(quick ? 'Quick checking...' : 'Running deep analysis...');
  document.getElementById('quickResult').classList.remove('show');
  document.getElementById('urlResult').classList.remove('show');
  try {
    const res  = await fetch(quick ? '/quick-url-check' : '/analyze-url', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url}) });
    const data = await res.json();
    if (data.success) { if (quick) displayQuickResult(data); else { window.lastUrlAnalysis = data; displayUrlResult(data); } }
    else alert('Error: ' + data.error);
  } catch(e) { alert('Failed to connect'); }
  finally { hideLoading(); }
}

function displayQuickResult(d) {
  const el = document.getElementById('quickResult');
  el.classList.add('show');
  document.getElementById('quickVerdict').textContent  = d.verdict;
  document.getElementById('quickVerdict').style.color  = d.color;
  document.getElementById('quickDetails').innerHTML    =
    (d.findings.length ? d.findings.map(f=>`⚠️ ${f}`).join('<br>') : '✓ No threats detected') +
    `<br><small style="color:var(--muted)">${d.note}</small>`;
}

function displayUrlResult(d) {
  const card = document.getElementById('urlResult');
  card.classList.add('show');
  const score = d.danger_score;
  const rc    = riskClass(score);
  document.getElementById('urlResultHeader').className = `result-header ${rc}`;
  document.getElementById('urlIcon').textContent  = d.risk_icon;
  document.getElementById('urlLevel').textContent = d.risk_level;
  document.getElementById('urlLevel').style.color = riskColor(score);
  document.getElementById('urlScore').textContent = score;
  document.getElementById('urlScore').style.color = riskColor(score);
  document.getElementById('urlSummary').textContent = d.summary;

  renderInfoGrid('domainInfo',   d.domain_info,   ['domain','registrar','creation_date','domain_age_days','expiration_date','registrant_country']);
  renderInfoGrid('sslInfo',      d.ssl_info,      ['issuer','issuer_org','valid_from','valid_until','days_until_expiry']);
  renderInfoGrid('redirectInfo', d.redirect_info, ['redirect_count','uses_shortener','crosses_domains','final_url']);
  renderInfoGrid('dnsInfo',      d.dns_info,      ['a_records','mx_records','ns_records']);
  renderInfoGrid('contentInfo',  d.content_info,  ['page_title','has_login_form','has_password_field','requests_sensitive_info','external_form_action','brand_mismatch','aitm_signals']);
  renderInfoGrid('aiInfo', {success:true, ml_probability:(d.ml_probability!==undefined? d.ml_probability+'%' : 'N/A'), ml_confidence:d.ml_confidence||'N/A', identity_score:(d.identity_score!==undefined? d.identity_score+'/100':'N/A'), registrable_domain:d.identity?.registrable_domain||'N/A', decoded_host:d.identity?.decoded_host||'N/A'}, ['ml_probability','ml_confidence','identity_score','registrable_domain','decoded_host']);

  const fl = document.getElementById('urlFindings'); fl.innerHTML = '';
  if (d.reasons?.length) {
    d.reasons.forEach(r => {
      const el = document.createElement('div');
      el.className = 'finding';
      el.innerHTML = `<div class="finding-dot ${score>=60?'red':''}"></div><span>${esc(r)}</span>`;
      fl.appendChild(el);
    });
  } else {
    fl.innerHTML = '<div class="finding"><span style="color:var(--safe)">✓ No risk factors detected</span></div>';
  }

  card.scrollIntoView({ behavior:'smooth', block:'nearest' });
  loadStats();
  maybeSendWebhookAlert('url', d.url, d.risk_level, score, d.reasons||[]);
}

function renderInfoGrid(id, info, fields) {
  const el = document.getElementById(id);
  if (!info?.success && info?.has_ssl === undefined) { el.innerHTML = '<p style="color:var(--muted);font-size:.85rem">Unavailable</p>'; return; }
  el.innerHTML = fields.map(f => {
    let v = info[f];
    if (Array.isArray(v)) v = v.join(', ') || 'None';
    if (typeof v === 'boolean') v = v ? '<span style="color:var(--warn)">Yes</span>' : 'No';
    else v = esc(String(v ?? 'N/A'));
    return `<div class="info-cell"><div class="info-cell-label">${f.replace(/_/g,' ')}</div><div class="info-cell-val">${v}</div></div>`;
  }).join('');
}

function analyzeUrlFromEmail(url) {
  document.querySelector('[data-tab="url"]').click();
  document.getElementById('urlInput').value = url;
  setTimeout(() => analyzeUrl(false), 200);
}

// ── BULK ──────────────────────────────────────────────────────
async function bulkScanUrls() {
  const urls = document.getElementById('bulkUrls').value.split('\n').filter(u=>u.trim());
  if (!urls.length) return alert('Enter at least one URL');
  if (urls.length > 10) return alert('Maximum 10 URLs');
  showLoading(`Scanning ${urls.length} URLs...`);
  try {
    const res  = await fetch('/bulk-url-check', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({urls}) });
    const data = await res.json();
    if (data.success) {
      const el = document.getElementById('bulkResults');
      el.classList.add('show');
      el.innerHTML = data.results.map(r =>
        `<div class="bulk-item"><span class="bulk-url">${esc(truncate(r.url,50))}</span><span class="pill ${pillClass(r.risk_level)}">${esc(r.risk_level||'Error')}</span></div>`
      ).join('');
    }
  } catch(e) { alert('Failed'); }
  finally { hideLoading(); }
}

async function expandUrl() {
  const url = document.getElementById('shortUrl').value.trim();
  if (!url) return;
  showLoading('Expanding...');
  try {
    const res  = await fetch('/expand-url', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url}) });
    const d    = await res.json();
    const el   = document.getElementById('expandResult');
    if (d.success) {
      el.classList.add('show');
      el.innerHTML = `<strong>Original:</strong> ${esc(d.original_url)}<br><strong>Final:</strong> ${esc(d.final_url)}<br><strong>Redirects:</strong> ${esc(String(d.redirect_count))}${d.error?`<br><span style="color:var(--warn)">${esc(d.error)}</span>`:''}`;
    }
  } catch(e) {}
  finally { hideLoading(); }
}

// ── QR ────────────────────────────────────────────────────────
const qrDrop  = document.getElementById('qrDrop');
const qrInput = document.getElementById('qrInput');
qrDrop.addEventListener('click', () => qrInput.click());
qrDrop.addEventListener('dragover', e => { e.preventDefault(); qrDrop.classList.add('over'); });
qrDrop.addEventListener('dragleave', () => qrDrop.classList.remove('over'));
qrDrop.addEventListener('drop', e => { e.preventDefault(); qrDrop.classList.remove('over'); if (e.dataTransfer.files[0]) handleQrFile(e.dataTransfer.files[0]); });
qrInput.addEventListener('change', e => { if (e.target.files[0]) handleQrFile(e.target.files[0]); });

function handleQrFile(file) {
  if (!file.type.startsWith('image/')) return alert('Please upload an image');
  const reader = new FileReader();
  reader.onload = e => {
    qrImageData = e.target.result;
    document.getElementById('qrImg').src = qrImageData;
    document.getElementById('qrPreview').style.display = 'block';
    qrDrop.style.display = 'none';
    document.getElementById('scanBtn').disabled = false;
  };
  reader.readAsDataURL(file);
}
function clearQr() {
  qrImageData = null;
  document.getElementById('qrPreview').style.display = 'none';
  qrDrop.style.display = 'block';
  document.getElementById('scanBtn').disabled = true;
  document.getElementById('qrResult').style.display = 'none';
}
async function scanQr() {
  if (!qrImageData) return;
  showLoading('Scanning QR code...');
  try {
    const res  = await fetch('/scan-qr', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({image:qrImageData}) });
    const d    = await res.json();
    const card = document.getElementById('qrResult');
    const body = document.getElementById('qrResultBody');
    card.style.display = 'block';
    body.innerHTML = d.success && d.results
      ? d.results.map(r => `<div style="padding:1rem;background:var(--off);border-radius:var(--r);border:1px solid var(--border);margin-bottom:.75rem"><div style="font-family:monospace;word-break:break-all;margin-bottom:.5rem">${esc(r.data)}</div>${r.url_assessment?`<div style="margin-bottom:.5rem">🤖 URL AI/identity risk: <strong>${esc(String(r.url_assessment.combined_score))}/100</strong></div>`:''}${r.is_url?`<button class="btn btn-primary btn-sm" onclick="analyzeUrlFromEmail('${esc(r.data)}')">Analyze URL</button>`:''}</div>`).join('')
      : `<p style="color:var(--danger)">❌ ${d.error || 'No QR code found'}</p>`;
  } catch(e) { alert('Failed'); }
  finally { hideLoading(); }
}

// ── HEADERS ───────────────────────────────────────────────────
async function analyzeHeaders() {
  const headers = document.getElementById('headerInput').value.trim();
  if (!headers) return alert('Please paste email headers');
  showLoading('Analyzing headers...');
  try {
    const res = await fetch('/analyze-headers', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({headers}) });
    const d   = await res.json();
    const card = document.getElementById('headerResult');
    const body = document.getElementById('headerResultBody');
    card.style.display = 'block';
    if (d.success) {
      const a = d.authentication;
      const authColor = s => s==='pass'?'auth-pass':s==='fail'?'auth-fail':s==='not_found'?'auth-none':'auth-warn';
      body.innerHTML = `
        <div class="res-section">
          <div class="res-section-title">Basic Info</div>
          <div class="info-grid">
            <div class="info-cell"><div class="info-cell-label">From</div><div class="info-cell-val">${esc(d.basic_info.from||'N/A')}</div></div>
            <div class="info-cell"><div class="info-cell-label">Subject</div><div class="info-cell-val">${esc(d.basic_info.subject||'N/A')}</div></div>
            <div class="info-cell"><div class="info-cell-label">Reply-To</div><div class="info-cell-val">${esc(d.basic_info.reply_to||'N/A')}</div></div>
            <div class="info-cell"><div class="info-cell-label">Return-Path</div><div class="info-cell-val">${esc(d.basic_info.return_path||'N/A')}</div></div>
          </div>
        </div>
        <div class="res-section">
          <div class="res-section-title">Authentication</div>
          <div class="auth-grid">
            <div class="auth-cell"><div class="auth-cell-label">SPF</div><div class="auth-cell-val ${authColor(a.spf.status)}">${a.spf.status.toUpperCase()}</div></div>
            <div class="auth-cell"><div class="auth-cell-label">DKIM</div><div class="auth-cell-val ${authColor(a.dkim.status)}">${a.dkim.status.toUpperCase()}</div></div>
            <div class="auth-cell"><div class="auth-cell-label">DMARC</div><div class="auth-cell-val ${authColor(a.dmarc.status)}">${a.dmarc.status.toUpperCase()}</div></div>
          </div>
          <div class="ml-box" style="margin-top:.75rem">
            <span class="ml-box-label">Overall Risk Score</span>
            <span class="ml-box-val" style="color:${riskColor(d.risk_score)}">${d.risk_level.toUpperCase()} (${d.risk_score}/100)</span>
          </div>
        </div>
        ${d.security_analysis?.length ? `
        <div class="res-section">
          <div class="res-section-title">Security Findings</div>
          <div class="findings">${d.security_analysis.map(f=>`<div class="finding"><div class="finding-dot ${f.severity==='high'?'red':''}"></div><span><strong>${f.severity}:</strong> ${esc(f.finding)}</span></div>`).join('')}</div>
        </div>` : ''}
      `;
    } else {
      body.innerHTML = `<p style="color:var(--danger)">❌ ${d.error}</p>`;
    }
  } catch(e) { alert('Failed'); }
  finally { hideLoading(); }
}

// ── HISTORY ───────────────────────────────────────────────────
async function loadStats() {
  try {
    const res = await fetch('/history');
    const d   = await res.json();
    if (!d.success) return;
    const s = d.stats;
    ['totalScans','emailScans','urlScans','highRiskCount'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.textContent = id==='totalScans'?s.total_scans||0:id==='emailScans'?s.by_type?.email||0:id==='urlScans'?s.by_type?.url||0:s.high_risk_count||0;
    });
    ['hTotalScans','hEmailScans','hUrlScans','hHighRisk'].forEach((id,i) => {
      const el = document.getElementById(id);
      if (el) el.textContent = [s.total_scans||0, s.by_type?.email||0, s.by_type?.url||0, s.high_risk_count||0][i];
    });
  } catch(e) {}
}

async function loadHistory(type=null) {
  try {
    const res = await fetch(type ? `/history?type=${type}` : '/history');
    const d   = await res.json();
    if (d.success) {
      renderHistory(d.scans);
      loadStats();
      buildChart(d.scans);
    }
  } catch(e) {}
}

function renderHistory(scans) {
  const el = document.getElementById('historyList');
  if (!scans?.length) { el.innerHTML = '<div class="empty">No scans yet</div>'; return; }
  el.innerHTML = scans.map(s => `
    <div class="history-item">
      <div class="history-info">
        <div class="history-type">${esc(s.type)}</div>
        <div class="history-target">${esc(truncate(s.target,55))}</div>
        <div class="history-time">${new Date(s.timestamp).toLocaleString()}</div>
      </div>
      <span class="pill ${pillClass(s.risk_level)}">${s.risk_score}</span>
    </div>`).join('');
}

function filterHistory(type, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  loadHistory(type==='all' ? null : type);
}

async function searchHistory() {
  const q = document.getElementById('historySearch').value.trim();
  if (!q) { loadHistory(); return; }
  const res = await fetch(`/history/search?q=${encodeURIComponent(q)}`);
  const d   = await res.json();
  if (d.success) renderHistory(d.results);
}

async function clearHistory() {
  if (!confirm('Clear all history?')) return;
  await fetch('/history/clear', { method:'POST' });
  loadHistory();
}

// ── THREAT FEED ───────────────────────────────────────────────
async function loadThreatFeed() {
  showLoading('Loading threats...');
  try {
    const res = await fetch('/threat-feed');
    const d   = await res.json();
    const el  = document.getElementById('threatFeed');
    el.innerHTML = d.success && d.feed.items.length
      ? d.feed.items.slice(0,20).map(i => `<div class="threat-item"><div class="threat-url">${esc(truncate(i.url,60))}</div><div class="threat-meta">${esc(i.source||'')} · ${esc(i.threat_type||'phishing')}</div></div>`).join('')
      : `<div class="empty">${d.feed?.status==='unavailable' ? 'Threat feed temporarily unavailable' : 'No threats loaded'}</div>`;
  } catch(e) { document.getElementById('threatFeed').innerHTML = '<div class="empty">Failed to load feed</div>'; }
  finally { hideLoading(); }
}

// ── LEARNING ──────────────────────────────────────────────────
async function loadLearningContent() {
  try {
    const [tips, types, actions] = await Promise.all([
      fetch('/learning/tips').then(r=>r.json()),
      fetch('/learning/types').then(r=>r.json()),
      fetch('/learning/actions').then(r=>r.json()),
    ]);
    if (tips.success) document.getElementById('phishingTips').innerHTML = tips.tips.map(t=>`<div class="tip-card"><h4>${esc(t.title)}</h4><p>${esc(t.description)}</p><div class="tip-example">${esc(t.example)}</div></div>`).join('');
    if (types.success) document.getElementById('phishingTypes').innerHTML = types.types.map(t=>`<div class="type-card"><h4>${esc(t.type)}</h4><p>${esc(t.description)}</p></div>`).join('');
    if (actions.success) {
      const a = actions.actions;
      document.getElementById('whatToDo').innerHTML = `
        <div class="action-card"><h4>📧 Received Suspicious Email</h4><ul>${a.if_received.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>
        <div class="action-card"><h4>🖱️ Clicked a Link</h4><ul>${a.if_clicked.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>
        <div class="action-card"><h4>🔐 Entered Information</h4><ul>${a.if_entered_info.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>`;
    }
  } catch(e) {}
}

// ── PREVENTION DOWNLOADS (detect -> block everywhere) ──────────
async function downloadPrevention(kind, filename) {
  const url = window.lastUrlAnalysis?.url;
  if (!url) return alert('Analyze a URL first');
  try {
    const res = await fetch('/export/' + kind, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({targets:[url]}) });
    if (!res.ok) return alert('Export failed');
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = filename; a.click();
    URL.revokeObjectURL(a.href);
  } catch(e) { alert('Export failed'); }
}

// ── PDF REPORTS ───────────────────────────────────────────────
async function generateEmailReport() {
  if (!window.lastEmailAnalysis) return alert('No analysis to export');
  showLoading('Generating PDF...');
  try {
    const res = await fetch('/generate-report', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({type:'email',data:window.lastEmailAnalysis}) });
    if (res.ok) { const blob = await res.blob(); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `email_report_${Date.now()}.pdf`; a.click(); }
    else alert('PDF reports may not be available');
  } catch(e) { alert('Failed'); }
  finally { hideLoading(); }
}

async function generateUrlReport() {
  if (!window.lastUrlAnalysis) return alert('No analysis to export');
  showLoading('Generating PDF...');
  try {
    const res = await fetch('/generate-report', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({type:'url',data:window.lastUrlAnalysis}) });
    if (res.ok) { const blob = await res.blob(); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `url_report_${Date.now()}.pdf`; a.click(); }
    else alert('Failed');
  } catch(e) { alert('Failed'); }
  finally { hideLoading(); }
}

// ── SCREENSHOT ────────────────────────────────────────────────
async function captureScreenshot() {
  if (!window.lastUrlAnalysis) return alert('Analyze a URL first');
  const section = document.getElementById('screenshotSection');
  const preview = document.getElementById('screenshotPreview');
  section.classList.add('show');
  preview.innerHTML = '<div style="padding:2rem;text-align:center;color:var(--muted)">📸 Capturing...</div>';
  try {
    const res  = await fetch('/screenshot', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:window.lastUrlAnalysis.url}) });
    const data = await res.json();
    if (data.success && data.screenshot_url) {
      preview.innerHTML = `<img src="${data.screenshot_url}" alt="Screenshot" onerror="this.parentElement.innerHTML='<p style=color:var(--muted)>Could not load screenshot</p>'">`;
    } else {
      preview.innerHTML = `<p style="color:var(--danger)">${data.error||'Screenshot unavailable'}</p>`;
    }
  } catch(e) { preview.innerHTML = '<p style="color:var(--danger)">Failed to capture</p>'; }
}

// ── SHARE ─────────────────────────────────────────────────────
async function shareAnalysis(type) {
  const data = type==='email' ? window.lastEmailAnalysis : window.lastUrlAnalysis;
  if (!data) return alert('No analysis to share');
  try {
    const res = await fetch('/share', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({type,data}) });
    const d   = await res.json();
    document.getElementById('shareTextArea').value = d.share_text || JSON.stringify(data, null, 2);
    document.getElementById('shareModal').classList.add('show');
    window._shareData = d;
  } catch(e) { alert('Failed'); }
}
function shareToTwitter() { if (window._shareData?.twitter_url) window.open(window._shareData.twitter_url,'_blank'); }
function shareViaEmail()  { if (window._shareData?.email_url)   window.location.href = window._shareData.email_url; }
function copyShareText()  { navigator.clipboard.writeText(document.getElementById('shareTextArea').value); }

// ── REPORT PHISHING ───────────────────────────────────────────
async function reportPhishing() {
  if (!window.lastUrlAnalysis) return alert('Analyze a URL first');
  try {
    const res = await fetch('/report-phishing', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:window.lastUrlAnalysis.url}) });
    const d   = await res.json();
    if (d.success) {
      const links = document.getElementById('reportLinks');
      links.innerHTML = Object.entries(d.report_urls).map(([name, url]) =>
        `<a href="${url}" target="_blank" class="report-link"><span>${name.replace(/_/g,' ')}</span><span class="report-link-arrow">→</span></a>`
      ).join('');
      document.getElementById('reportModal').classList.add('show');
    }
  } catch(e) { alert('Failed'); }
}

// ── FEEDBACK ──────────────────────────────────────────────────
async function submitFeedback(isPhishing) {
  if (!lastAnalyzedEmail) return alert('No email analyzed');
  await fetch('/feedback', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({subject:lastAnalyzedEmail.subject,body:lastAnalyzedEmail.body,is_phishing:isPhishing}) });
  alert('Thank you for your feedback');
}

// ── MODALS ────────────────────────────────────────────────────
function closeModal(id) { document.getElementById(id).classList.remove('show'); }
document.querySelectorAll('.modal-backdrop').forEach(m => {
  m.addEventListener('click', e => { if (e.target === m) m.classList.remove('show'); });
});

// ── COLLAPSIBLE ───────────────────────────────────────────────
function toggleCollapsible(btn) {
  const body = btn.nextElementSibling;
  const chev = btn.querySelector('.chevron');
  btn.classList.toggle('open');
  body.classList.toggle('open');
  chev.classList.toggle('open');
}

// ── UTILS ─────────────────────────────────────────────────────
function truncate(t, n) { return t?.length > n ? t.substring(0,n-3)+'...' : t||''; }
function esc(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }

// ── CHART ─────────────────────────────────────────────────────
let threatChart = null;

function buildChart(scans) {
  const ctx = document.getElementById('threatChart');
  if (!ctx) return;

  const recent = scans.slice(0, 20).reverse();
  const labels = recent.map(s => {
    const d = new Date(s.timestamp);
    return `${d.getMonth()+1}/${d.getDate()} ${d.getHours()}:${String(d.getMinutes()).padStart(2,'0')}`;
  });
  const scores = recent.map(s => s.risk_score || 0);
  const colors = scores.map(s =>
    s >= 80 ? '#991b1b' : s >= 60 ? '#dc2626' : s >= 40 ? '#d97706' : '#16a34a'
  );

  if (threatChart) threatChart.destroy();

  threatChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Threat Score',
        data: scores,
        backgroundColor: colors,
        borderRadius: 4,
        borderSkipped: false,
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => recent[items[0].dataIndex]?.target || '',
            label: (item) => `Score: ${item.raw}/100`
          }
        }
      },
      scales: {
        y: {
          min: 0, max: 100,
          grid: { color: '#e4e4e0' },
          ticks: { font: { size: 11 } }
        },
        x: {
          grid: { display: false },
          ticks: { font: { size: 10 }, maxRotation: 45 }
        }
      }
    }
  });
}

// ── ATTACHMENT ────────────────────────────────────────────────
let attachFileData = null;
let attachFileName = null;

const attachDrop  = document.getElementById('attachDrop');
const attachInput = document.getElementById('attachInput');

if (attachDrop) {
  attachDrop.addEventListener('click', () => attachInput.click());
  attachDrop.addEventListener('dragover', e => { e.preventDefault(); attachDrop.classList.add('over'); });
  attachDrop.addEventListener('dragleave', () => attachDrop.classList.remove('over'));
  attachDrop.addEventListener('drop', e => {
    e.preventDefault(); attachDrop.classList.remove('over');
    if (e.dataTransfer.files[0]) handleAttachFile(e.dataTransfer.files[0]);
  });
  attachInput.addEventListener('change', e => { if (e.target.files[0]) handleAttachFile(e.target.files[0]); });
}

function handleAttachFile(file) {
  if (file.size > 10 * 1024 * 1024) return alert('File too large. Maximum size is 10MB.');
  attachFileName = file.name;

  const reader = new FileReader();
  reader.onload = e => {
    attachFileData = e.target.result;
    document.getElementById('attachFilename').textContent = file.name;
    document.getElementById('attachFileSize').textContent = (file.size / 1024).toFixed(1) + ' KB';
    document.getElementById('attachFileInfo').style.display = 'flex';
    attachDrop.style.display = 'none';
    document.getElementById('attachScanBtn').disabled = false;
  };
  reader.readAsDataURL(file);
}

function clearAttach() {
  attachFileData = null; attachFileName = null;
  document.getElementById('attachFileInfo').style.display = 'none';
  attachDrop.style.display = 'block';
  document.getElementById('attachScanBtn').disabled = true;
  document.getElementById('attachResult').classList.remove('show');
}

async function scanAttachment() {
  if (!attachFileData || !attachFileName) return;
  showLoading('Analyzing attachment...');
  try {
    const res  = await fetch('/analyze-attachment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: attachFileName, file_data: attachFileData })
    });
    const data = await res.json();
    if (data.success) displayAttachResult(data);
    else alert('Error: ' + data.error);
  } catch(e) { alert('Failed to analyze attachment'); }
  finally { hideLoading(); }
}

function displayAttachResult(d) {
  const card = document.getElementById('attachResult');
  card.classList.add('show');
  const score = d.risk_score || 0;
  const rc = riskClass(score);

  document.getElementById('attachResultHeader').className = `result-header ${rc}`;

  const icons = { CRITICAL:'🚨', HIGH:'⚠️', MEDIUM:'🔶', LOW:'💡', SAFE:'✅' };
  document.getElementById('attachIcon').textContent  = icons[d.risk_level] || '📄';
  document.getElementById('attachLevel').textContent = d.risk_level;
  document.getElementById('attachLevel').style.color = riskColor(score);
  document.getElementById('attachScore').textContent = score;
  document.getElementById('attachScore').style.color = riskColor(score);
  document.getElementById('attachSummary').textContent = d.summary;

  document.getElementById('attachFileDetails').innerHTML = `
    <div class="info-cell"><div class="info-cell-label">Filename</div><div class="info-cell-val">${esc(d.filename)}</div></div>
    <div class="info-cell"><div class="info-cell-label">File Size</div><div class="info-cell-val">${d.file_size_kb} KB</div></div>
    <div class="info-cell"><div class="info-cell-label">Type</div><div class="info-cell-val">${esc(d.extension||'Unknown')}</div></div>
    <div class="info-cell"><div class="info-cell-label">SHA-256</div><div class="info-cell-val" style="font-family:monospace;font-size:.75rem">${esc(d.sha256||d.file_hash)}</div></div>
    <div class="info-cell"><div class="info-cell-label">Detected Type</div><div class="info-cell-val">${esc(d.detected_type||'unknown')}</div></div>
    <div class="info-cell"><div class="info-cell-label">QR Codes Inside</div><div class="info-cell-val">${d.qr_codes?.length ? esc(d.qr_codes.join(' · ')) : 'None'}</div></div>
    <div class="info-cell"><div class="info-cell-label">Embedded URLs</div><div class="info-cell-val">${d.embedded_urls?.length ? esc(d.embedded_urls.slice(0,3).join(' · ')) : 'None'}</div></div>
    <div class="info-cell"><div class="info-cell-label">Has Macros</div><div class="info-cell-val" style="color:${d.has_macros?'var(--danger)':'var(--safe)'}">${d.has_macros?'Yes ⚠️':'No'}</div></div>
    <div class="info-cell"><div class="info-cell-label">Has Scripts</div><div class="info-cell-val" style="color:${d.has_scripts?'var(--danger)':'var(--safe)'}">${d.has_scripts?'Yes ⚠️':'No'}</div></div>
  `;

  const fl = document.getElementById('attachFindings'); fl.innerHTML = '';
  if (d.risk_factors?.length) {
    d.risk_factors.forEach(r => {
      const el = document.createElement('div');
      el.className = 'finding';
      el.innerHTML = `<div class="finding-dot ${score>=60?'red':''}"></div><span>${esc(r)}</span>`;
      fl.appendChild(el);
    });
  } else {
    fl.innerHTML = '<div class="finding"><span style="color:var(--safe)">✓ No risk factors detected</span></div>';
  }

  card.scrollIntoView({ behavior:'smooth', block:'nearest' });
}

// ── WEBHOOK ───────────────────────────────────────────────────
function saveWebhook() {
  const url = document.getElementById('webhookUrl').value.trim();
  if (!url) return alert('Enter a webhook URL');
  localStorage.setItem('pip_webhook_url', url);
  showWebhookStatus('✓ Webhook URL saved', 'success');
}

function testWebhook() {
  const url = document.getElementById('webhookUrl').value.trim();
  if (!url) return alert('Enter a webhook URL first');
  fetch('/webhook/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ webhook_url: url })
  })
  .then(r => r.json())
  .then(d => {
    if (d.success) showWebhookStatus('✓ Test message sent to Slack successfully', 'success');
    else showWebhookStatus('✗ ' + d.error, 'error');
  })
  .catch(() => showWebhookStatus('✗ Connection failed', 'error'));
}

function showWebhookStatus(msg, type) {
  const el = document.getElementById('webhookStatus');
  el.innerHTML = `<div class="webhook-status ${type}">${msg}</div>`;
}

async function maybeSendWebhookAlert(scanType, target, riskLevel, riskScore, riskFactors) {
  const webhookUrl = localStorage.getItem('pip_webhook_url');
  if (!webhookUrl) return;
  if (riskScore < 60) return; // Only alert on HIGH and CRITICAL

  try {
    await fetch('/webhook/alert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        webhook_url: webhookUrl,
        scan_type: scanType,
        target,
        risk_level: riskLevel,
        risk_score: riskScore,
        risk_factors: riskFactors
      })
    });
  } catch(e) {
    console.warn('Webhook alert failed:', e);
  }
}

// ── INIT ──────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadStats();
  // Restore saved webhook URL
  const saved = localStorage.getItem('pip_webhook_url');
  const webhookInput = document.getElementById('webhookUrl');
  if (saved && webhookInput) webhookInput.value = saved;
});

// ── SOC TAB: cases, quality, detection content ────────────────
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => (
    {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function riskBadge(level) {
  const l = (level || 'UNKNOWN').toUpperCase();
  const cls = l.includes('CRITICAL') ? 'critical' : l.includes('HIGH') ? 'high'
            : l.includes('MEDIUM') ? 'medium' : l.includes('LOW') ? 'low' : 'safe';
  return `<span class="risk-badge ${cls}">${esc(l)}</span>`;
}

async function loadSoc() {
  loadCases();
  loadQuality();
}

async function loadCases() {
  const box = document.getElementById('caseList');
  if (!box) return;
  try {
    const res = await fetch('/api/cases?limit=25');
    const data = await res.json();
    if (!data.cases || !data.cases.length) {
      box.innerHTML = '<div class="empty">No cases yet — scan something risky</div>';
      return;
    }
    box.innerHTML = data.cases.map(c => `
      <div class="history-item">
        <div class="history-item-head">
          <strong>${esc(c.source)}</strong> ${riskBadge(c.verdict?.level)}
          <span class="history-item-score">${esc(c.verdict?.score ?? 0)}/100</span>
        </div>
        <div class="history-item-target">${esc(c.target)}</div>
        <div class="history-item-meta">
          ${esc(c.created_at)} · ${esc(c.ioc_count)} IOC(s)
          <button class="btn btn-secondary btn-sm" onclick="exportCase('${esc(c.id)}')">⬇️ Bundle</button>
          <button class="btn btn-primary btn-sm" onclick="blkCase('${esc(c.id)}')">🛡️ Block IOCs</button>
        </div>
      </div>`).join('');
  } catch (e) {
    box.innerHTML = '<div class="empty">Could not load cases</div>';
  }
}

async function loadQuality() {
  const box = document.getElementById('qualityPanel');
  if (!box) return;
  try {
    const res = await fetch('/api/quality');
    const q = await res.json();
    const rate = q.agreement?.rate;
    const rateText = rate === null || rate === undefined
      ? 'no labelled corrections yet'
      : `${(rate * 100).toFixed(1)}% (${q.agreement.labelled} labelled · floor ${(q.agreement.floor * 100).toFixed(0)}%)`;
    const evidence = Object.entries(q.evidence_frequency || {})
      .map(([code, n]) => `<div>${esc(code)} <strong>${esc(n)}</strong></div>`).join('') ||
      '<div class="empty">No evidence recorded yet</div>';
    box.innerHTML = `
      <div class="result-grid">
        <div><span class="result-label">Model/analyst agreement</span><div>${esc(rateText)}</div></div>
        <div><span class="result-label">Retrain verdict</span><div>${esc(q.agreement?.verdict || 'unknown')}</div></div>
        <div><span class="result-label">Corrections stored</span><div>${esc(q.corrections?.total ?? 0)}</div></div>
        <div><span class="result-label">Scans in history</span><div>${esc(q.history?.scans ?? 0)}</div></div>
      </div>
      <h3>Evidence frequency</h3>
      <div class="learn-section">${evidence}</div>`;
  } catch (e) {
    box.innerHTML = '<div class="empty">Could not load metrics</div>';
  }
}

async function exportCase(id) {
  try {
    const res = await fetch(`/api/cases/${encodeURIComponent(id)}?format=bundle`);
    const data = await res.json();
    if (!data.success) return alert('Case not available');
    const blob = new Blob([JSON.stringify(data.bundle, null, 2)], {type:'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = `phtect_case_${id}.json`; a.click();
    URL.revokeObjectURL(a.href);
  } catch (e) { alert('Export failed'); }
}

async function blkCase(id) {
  try {
    const res = await fetch(`/api/cases/${encodeURIComponent(id)}`);
    const data = await res.json();
    if (!data.success) return alert('Case not available');
    const iocs = data.case.iocs || [];
    if (!iocs.length) return alert('This case has no IOCs to block');
    const dl = await fetch('/export/dns-sinkhole', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({targets: iocs})
    });
    if (!dl.ok) return alert('Export failed');
    const blob = await dl.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = `phtect_case_${id}_sinkhole.txt`; a.click();
    URL.revokeObjectURL(a.href);
    await fetch(`/api/cases/${encodeURIComponent(id)}/action`, {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action: 'DNS sinkhole export generated from case IOCs'})
    });
    loadCases();
  } catch (e) { alert('Block failed'); }
}

async function downloadDetection(kind, filename) {
  const status = document.getElementById('detectionStatus');
  try {
    const res = await fetch('/export/' + kind, { method: 'GET' });
    if (!res.ok) {
      if (status) status.textContent = 'Export failed — scan a URL first so there are indicators.';
      return;
    }
    const n = res.headers.get('X-Ph-Tect-Indicators');
    const rejected = res.headers.get('X-Ph-Tect-Rejected');
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = filename; a.click();
    URL.revokeObjectURL(a.href);
    if (status) {
      status.textContent = `${filename} — ${n ?? '?'} indicator(s)` +
        (rejected && rejected !== '0' ? `, ${rejected} rejected as invalid` : '');
    }
  } catch (e) {
    if (status) status.textContent = 'Export failed.';
  }
}

// Load the SOC tab lazily the first time it is opened.
document.querySelectorAll('.tab').forEach(tab => {
  if (tab.dataset.tab !== 'soc') return;
  tab.addEventListener('click', () => { loadSoc(); });
});
