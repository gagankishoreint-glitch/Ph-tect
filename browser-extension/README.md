# 🛡️ Ph-tect Guard v3 — Email & Web Phishing Shield

Chrome/Edge (Manifest V3) extension that **reads the email in front of you and
the page under your cursor, tells you what it found, and stops you before you
proceed** — instead of asking you to copy-paste links into a scanner after the
fact.

📺 **Watch the demo:** [`docs/demo-walkthrough.mp4`](../docs/demo-walkthrough.mp4)

## What it does

| Layer | Where | What happens |
|---|---|---|
| **Webmail sentinel** | Gmail · Outlook · Yahoo · Proton (+ `/demo/inbox`) | When you *open* a message, a content script extracts sender, subject, body and link hrefs from the rendered page (adapter per provider, MutationObserver for SPA navigation). The Ph-tect server fuses email ML, BEC-intent and per-link URL ML/identity → a verdict **banner inside the email** before you act. Risky links are badged red and their clicks intercepted. |
| **Page sentinel** | Any site (opt-in access) | On each page it collects *structural* signals only — password form present? brand branding on the wrong domain? form posting elsewhere? — and shows a danger banner **before credentials are typed**. Submission on blocked pages is intercepted too. Outbound links are batch-scored and click-guarded. |
| **Click-time interstitial** | Browser-wide | Hosts scored CRITICAL are redirected by `declarativeNetRequest` to a full-page warning *before they load*. Proceeding needs an acknowledgement + 5-second delay (forced-attention design). Without site access it falls back to a hard block. |
| **Instant offline heuristics** | Everywhere | Lookalikes (`paypa1`), `@`-tricks, IP hosts, punycode and shorteners are scored locally in the extension (`guard_core.js`), so protection degrades gracefully when the server is off. |
| **Right-click & popup** (v2 features kept) | Anywhere | “Analyze Link for Phishing”, “Analyze This Page”, paste-a-URL popup, notifications, toolbar badge with the current page score. |

Warning UX follows the research: intervene **at the link**, show the **real
destination**, **explain why**, and make the safe choice the easy default.

## Privacy contract

- Webmail analysis reads **only the one opened message**, only on webmail
  origins, and sends it **only to your own Ph-tect server**. The extension
  endpoints (`/api/extension/*`) **store nothing** server-side.
- Page guarding reads page *structure* (forms, link URLs, brand words in
  titles). It never reads typed passwords or form values.
- All-sites access is an **optional permission**, requested at runtime only
  when you enable page guarding in Settings (MV3 least-privilege). Webmail
  protection works without it.
- No telemetry, no third-party endpoints.

Known limit: webmail UIs don't expose raw `Authentication-Results` headers,
so inside Gmail the extension judges content/sender/links; use Ph-tect's
header analyzer for full SPF/DKIM/DMARC forensics.

## Install (2 minutes)

1. Start Ph-tect: `gunicorn app:app --bind 0.0.0.0:5000` (or `python3 app.py`).
2. Chrome → `chrome://extensions` → enable **Developer mode**.
3. **Load unpacked** → select this `browser-extension/` folder.
4. Click the 🛡️ icon → ⚙️ Settings:
   - **Server URL** — default `http://localhost:5000` (for a remote server,
     add its origin to `host_permissions` in `manifest.json`).
   - Enable **webmail analysis**, **page guard** (browser asks for site
     access — that prompt is the page sentinel being switched on), and the
     **warning interstitial**.

## Try it without a Gmail account

The server ships safe simulations that use the same markup patterns as Gmail:

- `http://localhost:5000/demo/inbox` — 3 emails: legit GitHub notice (expect
  SAFE 0/100), PayPal phish (PHISHING, link click intercepted), CEO-fraud BEC
  (100/100, no links at all).
- `http://localhost:5000/demo/fake-login` — cloned PayPal login; the danger
  banner must appear before typing.

## Tests

```bash
node --test browser-extension/tests/guard_core.test.js   # 6 offline-heuristic unit tests
node --check browser-extension/*.js                      # syntax
```

## Files

- `manifest.json` — MV3 config; minimal static hosts (webmail + your server),
  `*://*/*` only as an *optional* permission.
- `guard_core.js` — pure shared heuristics (unit-tested, UMD).
- `guard_ui.js` — Shadow-DOM forced-attention link warning modal.
- `content_webmail.js` — per-provider message adapters + banner + link guard.
- `content_page.js` — generic page sentinel (registered dynamically).
- `background.js` — service worker: server client, cache, badge, DNR rules.
- `warning.html` / `warning.js` — full-page interstitial.
- `popup.html` / `popup.js` — this-tab verdict, stats, settings.
- `tests/` — Node unit tests. `icons/` — extension icons.
