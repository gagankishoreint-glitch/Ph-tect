'use strict';
/*
 * Warning interstitial logic.
 * - Asks the background worker for THIS tab's verdict (declarativeNetRequest
 *   redirects cannot carry the original URL, and anything in the URL bar
 *   would be attacker-controlled input — never trust it).
 * - "Visit anyway" unlocks only after an explicit acknowledgement AND a
 *   5-second delay (forced-attention + time-delay warning design).
 */
let target = null;

async function load(attempt) {
  const v = await chrome.runtime.sendMessage({ action: 'getWarnInfo' }).catch(() => null);
  if (!v && attempt < 6) return setTimeout(() => load(attempt + 1), 500);
  if (!v) {
    document.getElementById('url').textContent = 'Unknown destination (verdict unavailable)';
    return;
  }
  target = v;
  document.getElementById('url').textContent = v.url;
  document.getElementById('score').textContent = v.score;
  const ul = document.getElementById('reasons');
  (v.reasons || []).slice(0, 4).forEach(r => {
    const li = document.createElement('li');
    li.textContent = r;
    ul.appendChild(li);
  });
}

document.getElementById('back').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else location.href = 'about:blank';
});

const ack = document.getElementById('ack');
const proceed = document.getElementById('proceed');
const countdown = document.getElementById('countdown');
ack.addEventListener('change', () => {
  if (!ack.checked) { proceed.disabled = true; countdown.textContent = ''; return; }
  let left = 5;
  countdown.textContent = `(available in ${left}s)`;
  const iv = setInterval(() => {
    left -= 1;
    if (left <= 0) { clearInterval(iv); countdown.textContent = ''; if (ack.checked) proceed.disabled = false; }
    else countdown.textContent = `(available in ${left}s)`;
  }, 1000);
});

proceed.addEventListener('click', async () => {
  if (!target) return;
  const host = new URL(target.url).hostname;
  await chrome.runtime.sendMessage({ action: 'proceedOnce', host, url: target.url });
});

load(0);
