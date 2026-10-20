'use strict';
/*
 * Ph-tect Guard — generic page sentinel.
 *
 * Registered dynamically (chrome.scripting) only after the user grants
 * optional all-sites access, and statically on the local demo pages.
 * What it does, in order:
 *  1. Sends DOM danger signals (password form? brand on wrong domain?
 *     form posts elsewhere?) to /api/extension/page-check and shows a
 *     blocking banner BEFORE credentials are entered when warranted.
 *  2. Batch-scores outbound links on the page, badges risky ones, and
 *     intercepts clicks on them with a forced-attention warning.
 * It never reads typed passwords or form values — only structure.
 */
(function () {
  if (typeof chrome === 'undefined' || !chrome.runtime) return;
  if (window.__phtectPageGuard) return;
  window.__phtectPageGuard = true;

  const verdictByHref = new Map();

  function pageSignals() {
    const pw = document.querySelector('input[type="password"]');
    let formHost = '';
    if (pw && pw.form) {
      try { formHost = new URL(pw.form.action || location.href, location.href).hostname; } catch (e) { /* noop */ }
    }
    const titleAndHeadings = [document.title,
      ...[...document.querySelectorAll('h1,h2')].slice(0, 4).map(h => h.innerText || '')].join(' ');
    const imgAlts = [...document.querySelectorAll('img[alt]')].slice(0, 10).map(i => i.alt).join(' ');
    return {
      has_password_form: !!pw,
      form_action_host: formHost,
      brand_mentions: PhtectCore.brandMentionsIn(titleAndHeadings + ' ' + imgAlts)
    };
  }

  function showPageBanner(v) {
    document.getElementById('phtect-page-banner')?.remove();
    const host = document.createElement('div');
    host.id = 'phtect-page-banner';
    host.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const bad = v.action === 'block';
    const bar = document.createElement('div');
    bar.style.cssText = `font-family:system-ui,Segoe UI,Arial,sans-serif;background:${bad ? '#7f1d1d' : '#92400e'};color:#fff;padding:12px 18px;font-size:14px;display:flex;gap:14px;align-items:center;box-shadow:0 4px 24px rgba(0,0,0,.35);`;
    const txt = document.createElement('div');
    const strong = document.createElement('b');
    strong.textContent = bad
      ? `🛡️ Ph-tect: DANGER — this page looks like a credential-harvesting clone (${v.danger_score}/100). Do NOT type your password.`
      : `🛡️ Ph-tect: caution — this page has phishing-like traits (${v.danger_score}/100).`;
    txt.appendChild(strong);
    (v.reasons || []).slice(0, 2).forEach(r => {
      const d = document.createElement('div'); d.textContent = '• ' + r; txt.appendChild(d);
    });
    const back = document.createElement('button');
    back.textContent = '← Go back to safety';
    back.style.cssText = 'margin-left:auto;background:#fff;color:#7f1d1d;border:0;border-radius:9px;padding:9px 16px;font-weight:700;cursor:pointer;white-space:nowrap;';
    back.onclick = () => { if (history.length > 1) history.back(); else location.href = 'about:blank'; };
    const dismiss = document.createElement('button');
    dismiss.textContent = 'Dismiss';
    dismiss.style.cssText = 'background:transparent;color:#fff;border:1px solid rgba(255,255,255,.6);border-radius:9px;padding:9px 12px;cursor:pointer;white-space:nowrap;';
    dismiss.onclick = () => host.remove();
    bar.append(txt, back, dismiss);
    shadow.appendChild(bar);
    document.documentElement.appendChild(host);

    if (bad) {
      // Also stop credential submission itself, not just navigation.
      document.querySelectorAll('form').forEach(f => {
        if (f.querySelector('input[type="password"]') && !f.dataset.phtectGuarded) {
          f.dataset.phtectGuarded = '1';
          f.addEventListener('submit', (ev) => {
            ev.preventDefault(); ev.stopPropagation();
            PhtectUI.showLinkWarning({
              url: location.href, score: v.danger_score, reasons: v.reasons || [],
              onProceed: () => { f.dataset.phtectGuarded = 'off'; HTMLFormElement.prototype.submit.call(f); }
            });
          }, true);
        }
      });
    }
  }

  async function scanPage() {
    const settings = await chrome.runtime.sendMessage({ action: 'getSettings' }).catch(() => null);
    if (settings && settings.pageGuard === false) return;
    const local = PhtectCore.localUrlHeuristics(location.href);
    const res = await chrome.runtime.sendMessage({
      action: 'checkPage',
      payload: { url: location.href, title: document.title, signals: pageSignals() }
    }).catch(() => null);
    if (res && res.success) {
      if (res.action !== 'allow') showPageBanner(res);
    } else if (local.score >= 50) {
      showPageBanner({ action: local.score >= 80 ? 'block' : 'warn', danger_score: local.score, reasons: [...local.reasons, '(offline local check — server unreachable)'] });
    }
  }

  async function scanLinks() {
    const anchors = [...document.querySelectorAll('a[href^="http"]')];
    const urls = [...new Set(anchors.map(a => a.href))].slice(0, 50);
    if (!urls.length) return;
    const res = await chrome.runtime.sendMessage({ action: 'checkLinks', urls }).catch(() => null);
    const verdicts = res?.verdicts || {};
    anchors.forEach(a => {
      const v = verdicts[a.href] || (() => {
        const l = PhtectCore.localUrlHeuristics(a.href);
        return { score: l.score, reasons: l.reasons };
      })();
      verdictByHref.set(a.href, v);
      if (v.score >= 60) {
        a.style.outline = '3px solid #dc2626'; a.style.outlineOffset = '2px';
        a.title = `🛡️ Ph-tect: ${v.score}/100 — ${(v.reasons || [])[0] || 'high-risk destination'}`;
      } else if (v.score >= 35) {
        a.style.outline = '2px solid #d97706';
        a.title = `🛡️ Ph-tect: ${v.score}/100 — verify the destination`;
      }
      a.dataset.phtectScore = String(v.score);
    });
  }

  document.addEventListener('click', (ev) => {
    const a = ev.target.closest && ev.target.closest('a[href^="http"]');
    if (!a) return;
    const v = verdictByHref.get(a.href);
    const local = PhtectCore.localUrlHeuristics(a.href);
    const score = Math.max(v?.score || 0, local.score);
    const mismatch = PhtectCore.textHrefMismatch(a.innerText || '', a.href);
    if (score < 50 && !mismatch) return;
    ev.preventDefault(); ev.stopPropagation();
    const reasons = [...(v?.reasons || []), ...local.reasons];
    if (mismatch) reasons.unshift(`The link text shows ${mismatch.shown} but really goes to ${mismatch.real}`);
    PhtectUI.showLinkWarning({
      url: a.href, score: mismatch ? Math.max(score, 65) : score, reasons: reasons.slice(0, 3),
      onProceed: () => {
        chrome.runtime.sendMessage({ action: 'armInterstitial', url: a.href }).catch(() => {});
        if (a.target === '_blank') window.open(a.href, '_blank', 'noopener'); else location.href = a.href;
      }
    });
  }, true);

  let t1 = null, t2 = null;
  const rescan = () => { clearTimeout(t1); clearTimeout(t2); t1 = setTimeout(scanLinks, 600); t2 = setTimeout(scanPage, 900); };
  new MutationObserver(rescan).observe(document.documentElement || document, { childList: true, subtree: true });
  scanPage().then(scanLinks);
})();
