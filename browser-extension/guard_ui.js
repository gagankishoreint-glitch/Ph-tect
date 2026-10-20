'use strict';
/*
 * Ph-tect Guard — in-page warning UI shared by content scripts.
 *
 * Design follows the warning-effectiveness literature:
 *  - Intervene AT the link (link-focused warnings beat banner-only warnings).
 *  - Force attention: the only way through is to read and click the REAL
 *    destination URL shown inside the warning itself.
 *  - Always explain WHY in one or two human sentences.
 * Rendered inside a closed Shadow DOM so hostile pages cannot restyle,
 * read, or clickjack it, and all attacker-controlled strings are inserted
 * via textContent (never innerHTML).
 */
(function () {
  function el(tag, css, text) {
    const e = document.createElement(tag);
    if (css) e.style.cssText = css;
    if (text != null) e.textContent = text;
    return e;
  }

  function showLinkWarning({ url, score, reasons, onProceed }) {
    document.getElementById('phtect-guard-overlay')?.remove();
    const host = el('div', 'position:fixed;inset:0;z-index:2147483647;');
    host.id = 'phtect-guard-overlay';
    const shadow = host.attachShadow({ mode: 'closed' });

    const back = el('div', 'position:absolute;inset:0;background:rgba(8,10,18,.72);display:flex;align-items:center;justify-content:center;font-family:system-ui,Segoe UI,Arial,sans-serif;');
    const card = el('div', 'background:#fff;max-width:520px;width:92%;border-radius:16px;padding:26px 28px;box-shadow:0 24px 70px rgba(0,0,0,.5);color:#151a24;');
    card.appendChild(el('div', 'font-size:34px;text-align:center;', '🛡️'));
    card.appendChild(el('h2', 'text-align:center;margin:6px 0 4px;font-size:21px;color:#b91c1c;', 'Ph-tect stopped this click'));
    card.appendChild(el('p', 'text-align:center;margin:0 0 12px;color:#475069;font-size:14px;',
      `This destination scored ${score}/100 for phishing risk.`));

    const urlBox = el('div', 'background:#fef2f2;border:1px solid #fecaca;border-radius:10px;padding:10px 12px;font-size:13px;word-break:break-all;text-align:center;');
    urlBox.appendChild(el('div', 'color:#991b1b;font-weight:700;margin-bottom:4px;', 'REAL destination — read it carefully:'));
    const urlText = el('span', 'font-family:ui-monospace,Consolas,monospace;color:#7f1d1d;font-weight:600;', url);
    urlBox.appendChild(urlText);
    card.appendChild(urlBox);

    if (reasons && reasons.length) {
      const ul = el('ul', 'margin:14px 0 4px;padding-left:19px;font-size:13.5px;color:#333a49;line-height:1.55;');
      reasons.slice(0, 3).forEach(r => ul.appendChild(el('li', '', r)));
      card.appendChild(ul);
    }

    const row = el('div', 'display:flex;gap:10px;margin-top:18px;');
    const backBtn = el('button', 'flex:1;padding:12px;border:0;border-radius:10px;background:#166534;color:#fff;font-size:15px;font-weight:700;cursor:pointer;', '← Stay safe (recommended)');
    backBtn.onclick = () => host.remove();
    // Forced attention: "proceed" = clicking the revealed real URL itself.
    const goBtn = el('button', 'flex:1;padding:12px;border:1px solid #fca5a5;border-radius:10px;background:#fff;color:#b91c1c;font-size:13px;font-weight:600;cursor:pointer;',
      'I read the address above and still want to visit it');
    goBtn.onclick = () => { host.remove(); if (typeof onProceed === 'function') onProceed(); };
    row.append(backBtn, goBtn);
    card.appendChild(row);
    card.appendChild(el('p', 'text-align:center;color:#8a91a3;font-size:11.5px;margin:12px 0 0;',
      'Protected by Ph-tect Guard · When in doubt, open the service by typing its address yourself.'));
    back.appendChild(card);
    shadow.appendChild(back);
    document.documentElement.appendChild(host);
    backBtn.focus();
  }

  window.PhtectUI = { showLinkWarning };
})();
