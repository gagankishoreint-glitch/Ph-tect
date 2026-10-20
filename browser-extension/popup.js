// Popup script for Ph-tect Link Analyzer v2
const DEFAULT_API_BASE_URL = 'http://localhost:5000';
let API_BASE_URL = DEFAULT_API_BASE_URL;

async function loadApiBaseUrl() {
  const data = await chrome.storage.local.get(['apiBaseUrl', 'autoBlock', 'blockedHosts', 'pageGuard', 'webmailGuard', 'interstitial', 'stats']);
  API_BASE_URL = (data.apiBaseUrl || DEFAULT_API_BASE_URL).replace(/\/+$/, '');
  const input = document.getElementById('apiBaseUrl');
  if (input) input.value = data.apiBaseUrl || '';
  const toggle = document.getElementById('autoBlock');
  if (toggle) toggle.checked = data.autoBlock !== false;
  for (const id of ['pageGuard', 'webmailGuard', 'interstitial']) {
    const t = document.getElementById(id);
    if (t) t.checked = data[id] !== false;
  }
  const stats = data.stats || {};
  const statsEl = document.getElementById('guardStats');
  if (statsEl) statsEl.textContent =
    `Scanned: ${stats.pages || 0} pages · ${stats.emails || 0} emails · ${stats.links || 0} link batches — stopped ${stats.blocked || 0} dangerous site(s).`;
  // This tab's verdict (stored by the background worker on navigation)
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const v = tab && await chrome.runtime.sendMessage({ action: 'getPageVerdict', tabId: tab.id });
    const el = document.getElementById('pageVerdict');
    if (el) el.textContent = v ? `${v.level} — ${v.score}/100` : 'no verdict yet (reload the page)';
    if (el && v) el.style.color = v.score >= 60 ? '#f87171' : v.score >= 35 ? '#fbbf24' : '#34d399';
  } catch (e) { /* popup contexts */ }
  const blocked = Object.keys(data.blockedHosts || {});
  const list = document.getElementById('blockedList');
  if (list) list.textContent = blocked.length ? `⛔ Blocked: ${blocked.join(', ')}` : '';
  return API_BASE_URL;
}

const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const quickBtn = document.getElementById('quickBtn');
const loading = document.getElementById('loading');
const result = document.getElementById('result');
const error = document.getElementById('error');

document.addEventListener('DOMContentLoaded', async () => {
  await loadApiBaseUrl();
  const saveBtn = document.getElementById('saveSettingsBtn');
  if (saveBtn) saveBtn.addEventListener('click', async () => {
    const val = document.getElementById('apiBaseUrl').value.trim().replace(/\/+$/, '');
    const pageGuard = document.getElementById('pageGuard').checked;
    if (pageGuard) {
      // Optional-permission flow: ask for all-sites access only when the
      // user explicitly enables page guarding (MV3 least-privilege).
      const granted = await chrome.permissions.request({ origins: ['*://*/*'] }).catch(() => false);
      if (!granted) document.getElementById('pageGuard').checked = false;
    } else {
      await chrome.permissions.remove({ origins: ['*://*/*'] }).catch(() => {});
    }
    await chrome.storage.local.set({
      apiBaseUrl: val || DEFAULT_API_BASE_URL,
      autoBlock: document.getElementById('autoBlock').checked,
      pageGuard: document.getElementById('pageGuard').checked,
      webmailGuard: document.getElementById('webmailGuard').checked,
      interstitial: document.getElementById('interstitial').checked
    });
    await chrome.runtime.sendMessage({ action: 'syncPageGuard' }).catch(() => {});
    API_BASE_URL = val || DEFAULT_API_BASE_URL;
    document.getElementById('settingsStatus').textContent = '✅ Settings saved';
  });
  const clearBtn = document.getElementById('clearBlocksBtn');
  if (clearBtn) clearBtn.addEventListener('click', async () => {
    const res = await chrome.runtime.sendMessage({ action: 'clearBlocks' });
    document.getElementById('blockedList').textContent = '';
    document.getElementById('settingsStatus').textContent = `✅ Unblocked ${res?.cleared || 0} domain(s)`;
  });
  const data = await chrome.storage.local.get(['currentUrl', 'result', 'analyzing']);
  if (data.analyzing) {
    showLoading();
  } else if (data.result && data.result.success) {
    displayResult(data.result, data.currentUrl);
  }
});

analyzeBtn.addEventListener('click', () => {
  const url = urlInput.value.trim();
  if (url) analyzeUrl(url, false);
});

quickBtn.addEventListener('click', () => {
  const url = urlInput.value.trim();
  if (url) analyzeUrl(url, true);
});

urlInput.addEventListener('keypress', (e) => {
  if (e.key === 'Enter') {
    const url = urlInput.value.trim();
    if (url) analyzeUrl(url, false);
  }
});

async function analyzeUrl(url, quickCheck = false) {
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    url = 'https://' + url;
  }
  
  showLoading();
  hideError();
  
  try {
    const endpoint = quickCheck ? '/quick-url-check' : '/analyze-url';
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    
    const data = await response.json();
    
    if (data.success) {
      displayResult(data, url);
      await chrome.storage.local.set({ currentUrl: url, result: data, analyzing: false });
    } else {
      showError(data.error || 'Analysis failed');
    }
  } catch (err) {
    showError('Could not connect to server.');
    console.error(err);
  }
  
  hideLoading();
}

function displayResult(data, url) {
  result.classList.add('show');
  
  const score = data.danger_score || data.risk_score || 0;
  const level = data.risk_level || data.verdict || 'Unknown';
  
  let icon, color;
  if (score >= 60) { icon = '🚨'; color = '#ef4444'; }
  else if (score >= 30) { icon = '⚠️'; color = '#f59e0b'; }
  else { icon = '✅'; color = '#10b981'; }
  
  document.getElementById('riskIcon').textContent = icon;
  document.getElementById('riskLevel').textContent = level;
  document.getElementById('riskLevel').style.color = color;
  document.getElementById('riskScore').textContent = score;
  document.getElementById('riskScore').style.color = color;
  document.getElementById('urlDisplay').textContent = url;
  
  const findingsContainer = document.getElementById('findings');
  const reasons = data.reasons || data.findings || [];
  
  if (reasons.length > 0) {
    findingsContainer.innerHTML = `
      <h4>⚠️ Risk Factors</h4>
      ${reasons.slice(0, 5).map(r => `<div class="finding-item"><span>•</span><span>${escapeHtml(r)}</span></div>`).join('')}
      ${reasons.length > 5 ? `<div class="finding-item">+ ${reasons.length - 5} more...</div>` : ''}
    `;
  } else {
    findingsContainer.innerHTML = '<div class="finding-item" style="color: #10b981;">✅ No risk factors detected</div>';
  }
  
  document.getElementById('openFull').href = API_BASE_URL;
}

function showLoading() { loading.style.display = 'block'; result.classList.remove('show'); }
function hideLoading() { loading.style.display = 'none'; }
function showError(message) { error.textContent = message; error.style.display = 'block'; result.classList.remove('show'); }
function hideError() { error.style.display = 'none'; }
function escapeHtml(text) { const div = document.createElement('div'); div.textContent = text; return div.innerHTML; }
