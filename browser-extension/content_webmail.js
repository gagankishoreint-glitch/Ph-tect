'use strict';
/*
 * Ph-tect Guard — webmail sentinel.
 *
 * Runs ONLY on webmail origins (Gmail / Outlook / Yahoo / Proton + the
 * local demo inbox). When a message is OPENED, it reads that one message
 * from the rendered page (sender, subject, body text, link hrefs), asks
 * the Ph-tect server for a fused verdict, and shows it as a banner inside
 * the message BEFORE the user can act on it. Risky links inside the mail
 * are badged and their clicks are intercepted.
 *
 * Webmail is a hostile scraping environment: Gmail is a SPA with volatile
 * obfuscated class names, so each adapter uses an ordered selector chain.
 * A MutationObserver (childList only — attribute observation on Gmail
 * would melt the tab) re-scans when a different message is opened.
 * Raw headers are NOT available in webmail UIs; that remains a documented
 * limitation (full SPF/DKIM needs the pasted-header analyzer or mail APIs).
 */
(function () {
  const MAX_BODY = 10000;

  /* ------------------------- extraction adapters ------------------------- */

  function visible(els) {
    const list = [...els].filter(e => e.getClientRects && e.getClientRects().length > 0);
    return list.length ? list : [...els]; // layout-less fallback (tests)
  }
  function text(el) { return el ? (el.innerText || el.textContent || '').trim() : ''; }
  function collectLinks(bodyEl) {
    if (!bodyEl || !bodyEl.querySelectorAll) return [];
    return [...bodyEl.querySelectorAll('a[href]')]
      .map(a => ({ href: a.href, text: text(a).slice(0, 120) }))
      .filter(l => /^https?:/.test(l.href)).slice(0, 25);
  }

  function extractGmail(doc) {
    const bodies = visible(doc.querySelectorAll('.a3s'));
    const bodyEl = bodies[bodies.length - 1];
    if (!bodyEl) return null;
    const container = (bodyEl.closest && (bodyEl.closest('.gs') || bodyEl.closest('.adn'))) || bodyEl.parentElement;
    let sender = '';
    const gd = container && container.querySelector('span.gD');
    if (gd) {
      const name = gd.getAttribute('name') || text(gd);
      const email = gd.getAttribute('email') || '';
      sender = email ? `${name} <${email}>` : name;
    }
    if (!sender && container) sender = text(container.querySelector('h3.iw'));
    if (!sender) sender = text(doc.querySelector('h3.iw'));
    const subject = text(doc.querySelector('.hP'));
    if (!subject && !sender) return null;
    return { sender, subject, bodyText: text(bodyEl).slice(0, MAX_BODY), bodyEl, containerEl: container, links: collectLinks(bodyEl) };
  }

  function makeAdapter(subjectSels, bodySels, senderSels) {
    return function (doc) {
      let bodyEl = null;
      for (const s of bodySels) { const v = visible(doc.querySelectorAll(s)); if (v.length) { bodyEl = v[v.length - 1]; break; } }
      if (!bodyEl) return null;
      const pick = sels => { for (const s of sels) { const e = doc.querySelector(s); if (e && text(e)) return text(e); } return ''; };
      const subject = pick(subjectSels);
      const sender = pick(senderSels);
      if (!subject && !sender) return null;
      return { sender, subject, bodyText: text(bodyEl).slice(0, MAX_BODY), bodyEl,
               containerEl: bodyEl.parentElement, links: collectLinks(bodyEl) };
    };
  }

  const ADAPTERS = [
    { name: 'gmail', hosts: ['mail.google.com'], extract: extractGmail },
    { name: 'outlook', hosts: ['outlook.live.com', 'outlook.office.com', 'outlook.office365.com'],
      extract: makeAdapter(
        ['[data-testid="message-subject"]', 'div[role="heading"][aria-level="1"]'],
        ['[aria-label="Message body"]', '[data-testid="message-body"]', '.x_WordSection1'],
        ['[data-testid="sender-name"]', '[aria-label^="From"]', 'span.OuiDP']) },
    { name: 'yahoo', hosts: ['mail.yahoo.com'],
      extract: makeAdapter(
        ['[data-test-id="message-group-subject"]', 'h1'],
        ['[data-test-id="message-view"]', '.msg-body'],
        ['[data-test-id="message-from"]', '[data-test-id="from"]']) },
    { name: 'proton', hosts: ['mail.proton.me', 'mail.protonmail.com'],
      extract: makeAdapter(
        ['[data-testid="message:subject"]', 'h1'],
        ['[data-testid="message-content"]', '.message-content'],
        ['[data-testid="message:sender"]']) }
  ];

  function extractMessage(doc, host) {
    const ordered = [...ADAPTERS.filter(a => a.hosts.includes(host)), ...ADAPTERS.filter(a => !a.hosts.includes(host))];
    for (const a of ordered) {
      try { const m = a.extract(doc); if (m && (m.bodyText || m.subject)) { m.adapter = a.name; return m; } } catch (e) { /* next */ }
    }
    return null;
  }

  // Export for Node/jsdom tests; harmless in the browser.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { extractGmail, extractMessage, ADAPTERS };
  }
  if (typeof window !== 'undefined') window.PhtectWebmail = { extractGmail, extractMessage };
  if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.sendMessage) return;

  /* ------------------------------ banner UI ------------------------------ */

  function bannerColors(verdict) {
    return verdict === 'PHISHING' ? { bg: '#fef2f2', bd: '#dc2626', tx: '#7f1d1d', icon: '🚨' }
      : verdict === 'SUSPICIOUS' ? { bg: '#fffbeb', bd: '#d97706', tx: '#78350f', icon: '⚠️' }
      : verdict === 'SAFE' ? { bg: '#f0fdf4', bd: '#16a34a', tx: '#14532d', icon: '✅' }
      : { bg: '#eff6ff', bd: '#2563eb', tx: '#1e3a8a', icon: '🛡️' };
  }

  function renderBanner(msg, state, verdict) {
    document.getElementById('phtect-mail-banner')?.remove();
    const host = document.createElement('div');
    host.id = 'phtect-mail-banner';
    const shadow = host.attachShadow({ mode: 'closed' });
    const c = bannerColors(state === 'done' ? verdict.verdict : 'SCAN');
    const box = document.createElement('div');
    box.style.cssText = `font-family:system-ui,Segoe UI,Arial,sans-serif;background:${c.bg};border:1.5px solid ${c.bd};color:${c.tx};border-radius:12px;padding:12px 16px;margin:10px 0;font-size:13.5px;line-height:1.5;`;
    const head = document.createElement('div');
    head.style.cssText = 'font-weight:700;font-size:14px;display:flex;justify-content:space-between;gap:10px;';
    const left = document.createElement('span');
    left.textContent = state === 'scanning'
      ? '🛡️ Ph-tect is analysing this email…'
      : `${c.icon} Ph-tect verdict: ${verdict.verdict} — ${verdict.danger_score}/100 (${verdict.risk_level})`;
    const close = document.createElement('button');
    close.textContent = '✕';
    close.style.cssText = 'background:none;border:0;cursor:pointer;color:inherit;font-size:13px;';
    close.onclick = () => host.remove();
    head.append(left, close);
    box.appendChild(head);
    if (state === 'done') {
      (verdict.reasons || []).slice(0, 4).forEach(r => {
        const p = document.createElement('div'); p.textContent = '• ' + r; box.appendChild(p);
      });
      const rec = document.createElement('div');
      rec.style.cssText = 'margin-top:6px;font-weight:600;';
      rec.textContent = verdict.recommendation || '';
      box.appendChild(rec);
      const small = document.createElement('div');
      small.style.cssText = 'margin-top:4px;font-size:11.5px;opacity:.75;';
      small.textContent = `Email AI ${verdict.ml_probability}% · BEC intent ${verdict.bec_score}/100 · ${verdict.link_verdicts?.length || 0} link(s) checked · analysed locally by your Ph-tect server, not stored`;
      box.appendChild(small);
    }
    shadow.appendChild(box);
    const parent = msg.containerEl || msg.bodyEl.parentElement;
    if (parent) parent.insertBefore(host, msg.bodyEl);
    return host;
  }

  /* --------------------------- link guarding ----------------------------- */

  const verdictByHref = new Map();
  let emailScore = 0;

  function guardLinks(msg, verdict) {
    verdictByHref.clear();
    emailScore = verdict.danger_score || 0;
    for (const v of verdict.link_verdicts || []) verdictByHref.set(v.url, v);
    if (!msg.bodyEl.querySelectorAll) return;
    msg.bodyEl.querySelectorAll('a[href]').forEach(a => {
      const v = verdictByHref.get(a.href);
      if (!v) return;
      if (v.score >= 60) {
        a.style.outline = '3px solid #dc2626';
        a.style.outlineOffset = '2px';
        a.style.borderRadius = '4px';
        a.title = `🛡️ Ph-tect: ${v.score}/100 — ${(v.reasons || [])[0] || 'high-risk destination'}`;
      } else if (v.score >= 35) {
        a.style.outline = '2px solid #d97706';
        a.title = `🛡️ Ph-tect: ${v.score}/100 — check the address before clicking`;
      } else {
        a.title = `🛡️ Ph-tect: ${v.score}/100 — no strong risk signals`;
      }
      a.dataset.phtectScore = String(v.score);
    });
    if (!msg.bodyEl.dataset.phtectGuarded) {
      msg.bodyEl.dataset.phtectGuarded = '1';
      msg.bodyEl.addEventListener('click', (ev) => {
        const a = ev.target.closest && ev.target.closest('a[href]');
        if (!a) return;
        const v = verdictByHref.get(a.href);
        const local = window.PhtectCore ? PhtectCore.localUrlHeuristics(a.href) : { score: 0, reasons: [] };
        const score = Math.max(v?.score || 0, local.score, emailScore >= 60 ? 55 : 0);
        if (score < 50) return;
        ev.preventDefault(); ev.stopPropagation();
        PhtectUI.showLinkWarning({
          url: a.href, score,
          reasons: [...(v?.reasons || []), ...local.reasons].slice(0, 3),
          onProceed: () => window.open(a.href, '_blank', 'noopener')
        });
      }, true);
    }
  }

  /* ------------------------------ main loop ------------------------------ */

  let lastFingerprint = '';
  function fingerprint(m) {
    const s = `${m.sender}|${m.subject}|${(m.bodyText || '').slice(0, 200)}`;
    let h = 0; for (let i = 0; i < s.length; i++) h = ((h * 31) + s.charCodeAt(i)) >>> 0;
    return String(h);
  }

  async function scan() {
    const settings = await chrome.runtime.sendMessage({ action: 'getSettings' }).catch(() => null);
    if (settings && settings.webmailGuard === false) return;
    const msg = extractMessage(document, location.hostname);
    if (!msg) return;
    const fp = fingerprint(msg);
    if (fp === lastFingerprint) return;
    lastFingerprint = fp;
    renderBanner(msg, 'scanning', null);
    const res = await chrome.runtime.sendMessage({
      action: 'checkEmail',
      payload: { sender: msg.sender, subject: msg.subject, body: msg.bodyText, links: msg.links, source: msg.adapter }
    }).catch(() => null);
    if (!res || res.success === false) {
      // Offline: fall back to local link heuristics so the user still gets value.
      const localLinks = msg.links.map(l => {
        const h = PhtectCore.localUrlHeuristics(l.href);
        return { url: l.href, score: h.score, reasons: h.reasons };
      });
      const worst = Math.max(0, ...localLinks.map(l => l.score));
      const fallback = { verdict: worst >= 60 ? 'PHISHING' : worst >= 35 ? 'SUSPICIOUS' : 'SAFE',
        danger_score: worst, risk_level: PhtectCore.level(worst), ml_probability: '—', bec_score: '—',
        reasons: ['Ph-tect server unreachable — showing offline local checks only. Start the server for full AI analysis.'],
        recommendation: 'Treat unexpected links with caution until the server is back.', link_verdicts: localLinks };
      renderBanner(msg, 'done', fallback);
      guardLinks(msg, fallback);
      return;
    }
    renderBanner(msg, 'done', res);
    guardLinks(msg, res);
  }

  let timer = null;
  const schedule = () => { clearTimeout(timer); timer = setTimeout(scan, 450); };
  // Gmail & friends are SPAs: watch for newly opened messages.
  new MutationObserver(schedule).observe(document.documentElement || document, { childList: true, subtree: true });
  window.addEventListener('hashchange', schedule);
  schedule();
})();
