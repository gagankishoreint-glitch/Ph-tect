'use strict';
/*
 * Ph-tect Guard v3 — background service worker ("the brain").
 *
 * Responsibilities:
 *  - All network calls to the Ph-tect server (content scripts never fetch
 *    cross-origin themselves; MV3 best practice).
 *  - Instant local pre-verdicts via guard_core heuristics (offline-safe).
 *  - Click-time prevention: CRITICAL hosts are redirected by
 *    declarativeNetRequest to the warning.html interstitial.
 *  - Toolbar badge for the page currently being viewed.
 *  - Right-click link analysis (kept from v2) + settings/stats storage.
 *
 * Privacy: only the URLs being checked and (on webmail) the ONE opened
 * message leave the browser, and only to the user's own Ph-tect server.
 * Nothing is sent anywhere else; verdicts are cached locally for 10 min.
 */
importScripts('guard_core.js');

const DEFAULT_API_BASE_URL = 'http://localhost:5000';
const CACHE_TTL_MS = 10 * 60 * 1000;

/* ------------------------------ settings ------------------------------ */

async function getSettings() {
  const d = await chrome.storage.local.get(
    ['apiBaseUrl', 'pageGuard', 'webmailGuard', 'interstitial', 'autoBlock']);
  return {
    apiBaseUrl: (d.apiBaseUrl || DEFAULT_API_BASE_URL).replace(/\/+$/, ''),
    pageGuard: d.pageGuard !== false,
    webmailGuard: d.webmailGuard !== false,
    interstitial: d.interstitial !== false,
    autoBlock: d.autoBlock !== false
  };
}

async function bumpStat(key) {
  const d = await chrome.storage.local.get(['stats']);
  const stats = d.stats || { pages: 0, emails: 0, links: 0, warned: 0, blocked: 0 };
  stats[key] = (stats[key] || 0) + 1;
  await chrome.storage.local.set({ stats });
}

/* --------------------------- server client ---------------------------- */

const verdictCache = new Map();

async function apiPost(path, body) {
  const { apiBaseUrl } = await getSettings();
  const res = await fetch(`${apiBaseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return res.json();
}

/** Fused verdict for one URL: server if reachable, local heuristics if not. */
async function checkUrl(url) {
  const local = PhtectCore.localUrlHeuristics(url);
  const cached = verdictCache.get(url);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.v;
  let v;
  try {
    const d = await apiPost('/api/extension/link-check', { urls: [url] });
    const r = (d.results || [])[0];
    if (!r) throw new Error('empty');
    v = { url, score: Math.max(r.score, local.score), level: r.level,
          reasons: [...new Set([...(r.reasons || []), ...local.reasons])].slice(0, 5),
          ml: r.ml_probability, identity: r.identity_score, source: 'server' };
  } catch (e) {
    v = { url, score: local.score, level: local.level, reasons: local.reasons, source: 'offline-local' };
  }
  verdictCache.set(url, { at: Date.now(), v });
  return v;
}

async function checkLinks(urls) {
  const unique = [...new Set(urls)].slice(0, 50);
  const out = {};
  const missing = [];
  for (const u of unique) {
    const c = verdictCache.get(u);
    if (c && Date.now() - c.at < CACHE_TTL_MS) out[u] = c.v; else missing.push(u);
  }
  if (missing.length) {
    try {
      const d = await apiPost('/api/extension/link-check', { urls: missing });
      for (const r of d.results || []) {
        const local = PhtectCore.localUrlHeuristics(r.url);
        const v = { url: r.url, score: Math.max(r.score, local.score), level: r.level,
                    reasons: [...new Set([...(r.reasons || []), ...local.reasons])].slice(0, 5),
                    ml: r.ml_probability, identity: r.identity_score, source: 'server' };
        verdictCache.set(r.url, { at: Date.now(), v });
        out[r.url] = v;
      }
    } catch (e) { /* fall through to local */ }
    for (const u of missing) {
      if (!out[u]) {
        const local = PhtectCore.localUrlHeuristics(u);
        out[u] = { url: u, score: local.score, level: local.level, reasons: local.reasons, source: 'offline-local' };
      }
    }
  }
  await bumpStat('links');
  return out;
}

/* --------------------- click-time prevention (DNR) -------------------- */

function ruleIdForHost(host, kind) {
  let h = kind === 'allow' ? 7 : 0;
  for (let i = 0; i < host.length; i++) h = (h * 31 + host.charCodeAt(i)) >>> 0;
  return 10000 + (h % 800000);
}

/** Redirect a CRITICAL host to the warning interstitial (before it loads). */
async function armInterstitial(host, verdict) {
  if (!host || !chrome.declarativeNetRequest) return false;
  const settings = await getSettings();
  if (!settings.interstitial && !settings.autoBlock) return false;
  const bypass = (await chrome.storage.session.get(['bypass'])).bypass || {};
  if (bypass[host]) return false;

  // DNR 'redirect' needs host permission for the target; 'block' does not.
  // Prefer the education-rich interstitial when we may, hard-block otherwise.
  const canRedirect = await chrome.permissions
    .contains({ origins: [`*://${host}/*`] }).catch(() => false);
  const id = ruleIdForHost(host, 'warn');
  const warningUrl = chrome.runtime.getURL('warning.html');
  const rule = (settings.interstitial && canRedirect)
    ? { id, priority: 2, action: { type: 'redirect', redirect: { url: warningUrl } },
        condition: { urlFilter: `||${host}^`, resourceTypes: ['main_frame'] } }
    : { id, priority: 2, action: { type: 'block' },
        condition: { urlFilter: `||${host}^`, resourceTypes: ['main_frame'] } };
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [id], addRules: [rule] });

  const store = (await chrome.storage.session.get(['warnInfo'])).warnInfo || {};
  store[host] = verdict;
  await chrome.storage.session.set({ warnInfo: store });
  const local = await chrome.storage.local.get(['blockedHosts']);
  const blocked = local.blockedHosts || {};
  blocked[host] = { ruleId: id, blockedAt: Date.now() };
  await chrome.storage.local.set({ blockedHosts: blocked });
  await bumpStat('blocked');
  return true;
}

async function proceedOnce(host, tabId, targetUrl) {
  const bypass = (await chrome.storage.session.get(['bypass'])).bypass || {};
  bypass[host] = Date.now();
  await chrome.storage.session.set({ bypass });
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [ruleIdForHost(host, 'warn')] });
  if (tabId && targetUrl) await chrome.tabs.update(tabId, { url: targetUrl });
}

async function clearAllBlocks() {
  const data = await chrome.storage.local.get(['blockedHosts']);
  const ids = Object.values(data.blockedHosts || {}).map(b => b.ruleId);
  if (ids.length) await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
  await chrome.storage.local.set({ blockedHosts: {} });
  await chrome.storage.session.set({ bypass: {}, warnInfo: {} });
  return ids.length;
}

/* ------------------------------ badge --------------------------------- */

async function setBadge(tabId, score) {
  try {
    const color = score >= 60 ? '#dc2626' : score >= 35 ? '#d97706' : '#10b981';
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setBadgeText({ tabId, text: score >= 35 ? String(score) : '✓' });
  } catch (e) { /* tab gone */ }
}

// Score every top-level navigation and arm the interstitial for CRITICAL.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!/^https?:/.test(url)) return;
  const settings = await getSettings();
  if (!settings.pageGuard) return;
  const local = PhtectCore.localUrlHeuristics(url);
  if (local.official && local.score === 0) { setBadge(details.tabId, 0); return; }
  const v = await checkUrl(url);
  setBadge(details.tabId, v.score);
  await chrome.storage.session.set({ [`pageVerdict:${details.tabId}`]: v });
  if (v.score >= 80) {
    await armInterstitial(new URL(url).hostname, v);
    await bumpStat('warned');
  }
});

/* --------------------------- page-guard toggle ------------------------ */

const PAGE_GUARD_ID = 'phtect-page-guard';

async function syncPageGuardRegistration() {
  const settings = await getSettings();
  const granted = await chrome.permissions.contains({ origins: ['*://*/*'] }).catch(() => false);
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [PAGE_GUARD_ID] })
    .catch(() => []);
  if (settings.pageGuard && granted && !existing.length) {
    await chrome.scripting.registerContentScripts([{
      id: PAGE_GUARD_ID, matches: ['*://*/*'], js: ['guard_core.js', 'content_page.js'],
      runAt: 'document_idle', persistAcrossSessions: true
    }]);
  } else if ((!settings.pageGuard || !granted) && existing.length) {
    await chrome.scripting.unregisterContentScripts({ ids: [PAGE_GUARD_ID] });
  }
}

/* ------------------------------ lifecycle ----------------------------- */

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'analyzeLink', title: '🛡️ Analyze Link for Phishing', contexts: ['link'] });
  chrome.contextMenus.create({ id: 'quickCheck', title: '⚡ Quick Check Link', contexts: ['link'] });
  chrome.contextMenus.create({ id: 'analyzePage', title: '🛡️ Analyze This Page with Ph-tect', contexts: ['page'] });
  syncPageGuardRegistration();
  console.log('Ph-tect Guard v3 installed');
});
chrome.runtime.onStartup.addListener(syncPageGuardRegistration);

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === 'analyzePage' && tab && tab.url) {
    const v = await checkUrl(tab.url);
    setBadge(tab.id, v.score);
    notify(v, tab.url);
    return;
  }
  const url = info.linkUrl;
  if (!url) return;
  const v = await checkUrl(url);
  if (v.score >= 80) await armInterstitial(new URL(url).hostname, v);
  notify(v, url);
});

function notify(v, url) {
  if (!chrome.notifications) return;
  const title = v.score >= 60 ? '🚨 HIGH RISK DETECTED!' : v.score >= 35 ? '⚠️ Suspicious' : '✅ Appears Safe';
  chrome.notifications.create({
    type: 'basic', iconUrl: 'icons/icon48.png', title,
    message: `${v.level} — ${v.score}/100\n${(v.reasons || [])[0] || url}`,
    priority: v.score >= 60 ? 2 : 1
  });
}

/* ------------------------------ messaging ----------------------------- */

chrome.runtime.onMessage.addListener((req, sender, sendResponse) => {
  (async () => {
    try {
      switch (req.action) {
        case 'getSettings':
          return sendResponse(await getSettings());
        case 'checkLinks':
          return sendResponse({ verdicts: await checkLinks(req.urls || []) });
        case 'checkUrl':
          return sendResponse(await checkUrl(req.url));
        case 'checkEmail': {
          const d = await apiPost('/api/extension/email-check', req.payload || {});
          await bumpStat('emails');
          if (sender.tab) setBadge(sender.tab.id, d.danger_score || 0);
          return sendResponse(d);
        }
        case 'checkPage': {
          const d = await apiPost('/api/extension/page-check', req.payload || {});
          await bumpStat('pages');
          if (d.action === 'block' && req.payload && req.payload.url) {
            await armInterstitial(new URL(req.payload.url).hostname,
              { url: req.payload.url, score: d.danger_score, level: d.risk_level, reasons: d.reasons });
          }
          if (sender.tab) setBadge(sender.tab.id, d.danger_score || 0);
          return sendResponse(d);
        }
        case 'armInterstitial': {
          const v = await checkUrl(req.url);
          if (v.score >= 50) await armInterstitial(new URL(req.url).hostname, v);
          return sendResponse(v);
        }
        case 'getWarnInfo': {
          // The warning page runs in the SAME tab that was redirected, so
          // look up that tab's last verdict (DNR redirects cannot carry the
          // original URL with them).
          if (sender.tab) {
            const key = `pageVerdict:${sender.tab.id}`;
            const d = await chrome.storage.session.get([key]);
            if (d[key]) return sendResponse(d[key]);
          }
          const store = (await chrome.storage.session.get(['warnInfo'])).warnInfo || {};
          return sendResponse((req.host && store[req.host]) || null);
        }
        case 'proceedOnce':
          await proceedOnce(req.host, sender.tab && sender.tab.id, req.url);
          return sendResponse({ ok: true });
        case 'clearBlocks':
          return sendResponse({ cleared: await clearAllBlocks() });
        case 'syncPageGuard':
          await syncPageGuardRegistration();
          return sendResponse({ ok: true });
        case 'getPageVerdict': {
          const key = `pageVerdict:${req.tabId}`;
          const d = await chrome.storage.session.get([key]);
          return sendResponse(d[key] || null);
        }
        default:
          return sendResponse({ error: 'unknown action' });
      }
    } catch (e) {
      return sendResponse({ success: false, error: String(e && e.message || e), offline: true });
    }
  })();
  return true; // keep the message channel open for async response
});
