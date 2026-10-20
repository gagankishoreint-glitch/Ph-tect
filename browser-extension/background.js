// Background service worker for Ph-tect Link Analyzer v2
// - Server URL is user-configurable (popup → Settings), default localhost.
// - CRITICAL verdicts (>= 80) are hard-blocked at click-time via
//   declarativeNetRequest dynamic rules (unless the user disables it).

const DEFAULT_API_BASE_URL = 'http://localhost:5000';

async function getApiBaseUrl() {
  const data = await chrome.storage.local.get(['apiBaseUrl']);
  const url = (data.apiBaseUrl || DEFAULT_API_BASE_URL).replace(/\/+$/, '');
  return url;
}

function ruleIdForHost(host) {
  let h = 0;
  for (let i = 0; i < host.length; i++) h = (h * 31 + host.charCodeAt(i)) >>> 0;
  return 10000 + (h % 800000);
}

async function blockHost(host) {
  if (!host || !chrome.declarativeNetRequest) return false;
  const id = ruleIdForHost(host);
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [id],
    addRules: [{
      id,
      priority: 1,
      action: { type: 'block' },
      condition: { urlFilter: `||${host}^`, resourceTypes: ['main_frame'] }
    }]
  });
  const data = await chrome.storage.local.get(['blockedHosts']);
  const blocked = data.blockedHosts || {};
  blocked[host] = { ruleId: id, blockedAt: Date.now() };
  await chrome.storage.local.set({ blockedHosts: blocked });
  return true;
}

async function clearAllBlocks() {
  const data = await chrome.storage.local.get(['blockedHosts']);
  const ids = Object.values(data.blockedHosts || {}).map(b => b.ruleId);
  if (ids.length && chrome.declarativeNetRequest) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
  }
  await chrome.storage.local.set({ blockedHosts: {} });
  return ids.length;
}

// Create context menu on install
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'analyzeLink',
    title: '🛡️ Analyze Link for Phishing',
    contexts: ['link']
  });

  chrome.contextMenus.create({
    id: 'quickCheck',
    title: '⚡ Quick Check Link',
    contexts: ['link']
  });

  console.log('Ph-tect Link Analyzer extension installed');
});

// Handle context menu clicks
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const url = info.linkUrl;

  if (info.menuItemId === 'analyzeLink') {
    await analyzeUrl(url, false);
  } else if (info.menuItemId === 'quickCheck') {
    await analyzeUrl(url, true);
  }
});

// Analyze URL function
async function analyzeUrl(url, quickCheck = false) {
  try {
    await chrome.storage.local.set({
      analyzing: true,
      currentUrl: url,
      result: null
    });

    const apiBaseUrl = await getApiBaseUrl();
    const endpoint = quickCheck ? '/quick-url-check' : '/analyze-url';

    const response = await fetch(`${apiBaseUrl}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });

    const data = await response.json();

    await chrome.storage.local.set({
      analyzing: false,
      currentUrl: url,
      result: data,
      timestamp: Date.now()
    });

    if (data.success) {
      const riskScore = data.danger_score || data.risk_score || 0;
      const riskLevel = data.risk_level || data.verdict || 'Unknown';

      // Detect -> block: stop the click before credential entry
      let blockedNote = '';
      const settings = await chrome.storage.local.get(['autoBlock']);
      if (riskScore >= 80 && settings.autoBlock !== false) {
        try {
          const host = new URL(url).hostname;
          if (await blockHost(host)) blockedNote = '\n⛔ Domain blocked in this browser.';
        } catch (e) { console.warn('Block failed', e); }
      }

      let notificationTitle = '🛡️ Link Analysis Complete';

      if (riskScore >= 60) {
        notificationTitle = '🚨 HIGH RISK DETECTED!';
      } else if (riskScore >= 30) {
        notificationTitle = '⚠️ Suspicious Link';
      } else {
        notificationTitle = '✅ Link Appears Safe';
      }

      if (chrome.notifications) {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/icon48.png',
          title: notificationTitle,
          message: `${riskLevel}\nScore: ${riskScore}/100${blockedNote}\nClick extension icon for details.`,
          priority: riskScore >= 60 ? 2 : 1
        });
      }
    }

  } catch (error) {
    console.error('Analysis error:', error);
    await chrome.storage.local.set({
      analyzing: false,
      result: { success: false, error: error.message },
      timestamp: Date.now()
    });
  }
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getApiUrl') {
    getApiBaseUrl().then(apiUrl => sendResponse({ apiUrl }));
    return true;
  }
  if (request.action === 'clearBlocks') {
    clearAllBlocks().then(count => sendResponse({ cleared: count }));
    return true;
  }
  return true;
});
