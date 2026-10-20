'use strict';
/*
 * Ph-tect Guard core — pure, dependency-free heuristics shared by the
 * content scripts and the background service worker.
 *
 * Purpose: give an INSTANT local pre-verdict (works even when the Ph-tect
 * server is unreachable) and provide shared helpers. The authoritative
 * verdict always comes from the server (ML ensemble + identity engine).
 *
 * UMD-lite: works as a content-script global (window.PhtectCore) and as a
 * Node module for unit tests (module.exports).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.PhtectCore = api;
})(typeof window !== 'undefined' ? window : globalThis, function () {

  const OFFICIAL = {
    paypal: ['paypal.com'], google: ['google.com'], microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'],
    apple: ['apple.com'], amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in'], netflix: ['netflix.com'],
    facebook: ['facebook.com'], instagram: ['instagram.com'], whatsapp: ['whatsapp.com'],
    chase: ['chase.com'], wellsfargo: ['wellsfargo.com'], binance: ['binance.com'], coinbase: ['coinbase.com'],
    github: ['github.com'], linkedin: ['linkedin.com'], dropbox: ['dropbox.com'], dhl: ['dhl.com'],
    fedex: ['fedex.com'], usps: ['usps.com'], bankofamerica: ['bankofamerica.com'], hsbc: ['hsbc.com'],
    steam: ['steampowered.com', 'steamcommunity.com'], discord: ['discord.com'], spotify: ['spotify.com'],
    ebay: ['ebay.com'], walmart: ['walmart.com'], outlook: ['outlook.com', 'live.com'], yahoo: ['yahoo.com']
  };
  const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 's.id']);
  const ABUSED_TLDS = new Set(['xyz', 'top', 'club', 'click', 'buzz', 'work', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'loan', 'fit', 'site', 'online', 'website']);
  const TWO_LEVEL = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.in', 'org.in', 'ac.in', 'gov.in', 'com.au', 'com.br', 'co.jp', 'com.cn', 'co.kr', 'com.sg', 'co.za', 'com.mx', 'co.id', 'com.my']);
  const CONFUSABLES = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's',
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd' };
  const LURES = ['login', 'signin', 'verify', 'password', 'account', 'secure', 'wallet', 'billing', 'update', 'confirm', 'suspended'];

  function registrableDomain(host) {
    host = (host || '').toLowerCase().replace(/\.$/, '');
    const parts = host.split('.').filter(Boolean);
    if (parts.length <= 2) return host;
    if (TWO_LEVEL.has(parts.slice(-2).join('.'))) return parts.slice(-3).join('.');
    return parts.slice(-2).join('.');
  }

  function skeleton(text) {
    let out = '';
    for (const ch of (text || '').toLowerCase()) out += (CONFUSABLES[ch] || ch);
    return out.replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  function editDistance1(a, b) {
    if (a === b) return 0;
    if (Math.abs(a.length - b.length) > 1) return 2;
    let i = 0, j = 0, edits = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) { i++; j++; continue; }
      if (++edits > 1) return 2;
      if (a.length > b.length) i++; else if (b.length > a.length) j++; else { i++; j++; }
    }
    return edits + ((i < a.length || j < b.length) ? 1 : 0);
  }

  function level(score) {
    return score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH RISK' : score >= 40 ? 'MEDIUM' : score >= 20 ? 'LOW' : 'SAFE';
  }

  /** Instant, offline URL pre-verdict: {score, level, reasons[]}. */
  function localUrlHeuristics(rawUrl) {
    const reasons = [];
    let score = 0;
    let u;
    try { u = new URL(rawUrl); } catch (e) { return { score: 0, level: 'SAFE', reasons }; }
    const host = (u.hostname || '').toLowerCase();
    const apex = registrableDomain(host);
    const apexLabel = apex.split('.')[0] || '';
    const full = rawUrl.toLowerCase();

    const flag = (points, why) => { score = Math.max(score, points); if (!reasons.includes(why)) reasons.push(why); };

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) flag(70, 'Destination is a raw IP address, not a named website');
    if (u.username) flag(85, 'URL hides the real destination behind an "@" — anything before @ is fake');
    if (host.includes('xn--')) flag(55, 'Punycode (internationalized) hostname — a common lookalike trick');
    if (SHORTENERS.has(host)) flag(40, 'URL shortener hides the real destination');
    const tld = host.split('.').pop();
    if (ABUSED_TLDS.has(tld) && LURES.some(w => full.includes(w))) flag(50, `Credential-style link on a high-abuse .${tld} domain`);
    if (host.split('.').length >= 5) flag(45, 'Unusually deep subdomain chain');

    const skel = skeleton(apexLabel);
    const sub = host.split('.').slice(0, Math.max(0, host.split('.').length - apex.split('.').length)).join('.');
    for (const [brand, officials] of Object.entries(OFFICIAL)) {
      if (officials.includes(apex)) continue;
      if (skel === brand && apexLabel !== brand) { flag(88, `Lookalike domain visually imitates ${brand}`); break; }
      if (brand.length >= 5 && editDistance1(skel, brand) === 1) { flag(78, `Typosquat: one character away from ${brand}`); break; }
      if (sub && skeleton(sub).includes(brand)) { flag(82, `'${brand}' appears in a subdomain, but the real site is ${apex}`); break; }
      if (apexLabel.includes(brand) && apexLabel !== brand && apexLabel.length > brand.length + 2) {
        flag(62, `Domain embeds the '${brand}' brand but is not an official ${brand} domain`); break;
      }
    }
    // Genuinely official domains are never brand-impersonation.
    const isOfficial = Object.values(OFFICIAL).some(list => list.includes(apex));
    if (isOfficial && !u.username) return { score: 0, level: 'SAFE', reasons: [], official: true };
    return { score: Math.min(score, 100), level: level(Math.min(score, 100)), reasons, official: isOfficial };
  }

  /** True when visible link text shows one domain but the href goes to another. */
  function textHrefMismatch(text, href) {
    try {
      const m = (text || '').toLowerCase().match(/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/);
      if (!m || !/\.[a-z]{2,}$/.test(m[1])) return null;
      const shown = registrableDomain(m[1]);
      const real = registrableDomain(new URL(href).hostname);
      return shown !== real ? { shown, real } : null;
    } catch (e) { return null; }
  }

  function isOfficialHost(host) {
    const apex = registrableDomain(host);
    return Object.values(OFFICIAL).some(list => list.includes(apex));
  }

  function brandMentionsIn(text) {
    const t = (text || '').toLowerCase();
    return Object.keys(OFFICIAL).filter(b => t.includes(b));
  }

  return { OFFICIAL, registrableDomain, skeleton, localUrlHeuristics, textHrefMismatch, isOfficialHost, brandMentionsIn, level };
});
