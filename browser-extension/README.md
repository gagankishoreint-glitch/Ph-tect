# 🛡️ Ph-tect Link Analyzer — Browser Extension v2

Chrome/Edge (Manifest v3) extension: right-click any link to analyze it
for phishing before you navigate — and **critical domains (score ≥ 80)
are hard-blocked at click-time** in your browser.

## Installation

1. Start Ph-tect (`python3 app.py` or your deployment).
2. Open Chrome → `chrome://extensions/`
3. Enable "Developer mode" (top right)
4. Click "Load unpacked" → select this `browser-extension` folder
   (icons are included).

## Configure your server

Click the extension icon → ⚙️ Settings:

- **Ph-tect server URL** — default `http://localhost:5000`. Point it at
  your own deployment (for non-localhost/Render hosts, add the origin to
  `host_permissions` in `manifest.json` first).
- **Auto-block critical domains** — when a checked domain scores ≥ 80,
  a `declarativeNetRequest` rule blocks main-frame navigation to it.
  Use **Unblock all** to clear every block.

## Usage

- **Right-click a link** → "🛡️ Analyze Link for Phishing" (full) or
  "⚡ Quick Check Link" (fast ML + identity). A notification shows the
  verdict; open the popup for findings.
- **Popup** → paste any URL → Analyze / Quick.

## Files

- `manifest.json` — extension configuration (MV3, notifications +
  declarativeNetRequest permissions)
- `background.js` — service worker: context menus, analysis, blocking
- `popup.html` / `popup.js` — popup UI + settings
- `icons/` — extension icons
