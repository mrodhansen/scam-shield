# Scam Shield

An offline, standalone Chrome extension that detects scams across webpages, pop-ups, links, buttons, ads, and webmail—and freezes interaction until you explicitly choose to view the page or close the tab. No desktop server, no cloud APIs, and no tracking.

## Architecture

- **`packages/protocol`**: Strict Zod request/response schemas and shared TypeScript types.
- **`packages/core`**: Fast offline rule and fusion engine:
  - **Tier 0 — Fast Rule & Code Engine (`< 1 ms`)**: Lookalike domains, Punycode, raw IP URLs, free-host random subdomains, mismatched link/button destinations, double-extension executables, fake download ads, hidden ClickFix clipboard shell payloads, Telegram/Discord exfiltration, `eval(atob(...))`, stealth autofill traps, clickjack overlays, hidden iframes, and webmail spoofing.
  - **Tier 1a — System 1 Text Model (`~29 MB`, 8-bit ONNX, MIT)**: `onnx-community/bert-small-phishing-ONNX` running locally in WebAssembly inside a Chrome Manifest V3 Offscreen Document.
  - **Tier 1b — System 1 Vision Model (`~90 MB`, 8-bit ONNX, Apache-2.0)**: `onnx-community/siglip2-base-patch16-224-ONNX` (`vision_model_uint8.onnx`) matched in memory against 34 bundled visual prototypes (`vision-prototypes.json`).
- **`apps/extension`**: Standalone Manifest V3 Chrome extension containing:
  - Background service worker + hidden Offscreen Document running ONNX Runtime Web (`ort/`) strictly offline from Origin Private File System (OPFS) storage.
  - Full-page Dashboard (`dashboard.html`) with Overview, Offline Scanner, Activity log, Models manager (one-click download or choose an existing local models folder), and Rules.
  - Compact toolbar popup (`popup.html`) and closed Shadow DOM in-page blocker (`content.js`) covering blocked links/buttons completely, placing clickable warnings beside medium-risk links, and showing a floating bottom-right **Re-block** button after you reveal a blocked page or item.
- **`demo/`**: Harmless local test webpages served on `http://127.0.0.1:47900/`.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Build shared packages and the standalone Chrome extension
npm run build
```

## Load in Chrome / Chromium

1. Open `chrome://extensions` in Chrome, Chromium, Brave, or Edge.
2. Turn on **Developer mode** in the top right.
3. Click **Load unpacked** and select `apps/extension/dist`.
4. Scam Shield automatically opens the **Models** setup tab if models are not stored yet:
   - Click **Download (~119 MB)** to download the offline models directly into browser storage, or
   - Click **Choose local folder** and select a folder where you already downloaded them (for example `~/.scam-shield/models`).

## Try the Offline Demo Pages

```bash
npm run demo
```

Visit `http://127.0.0.1:47900/` in Chrome to test safe news with blocked links/buttons/ads, spoofed webmail, a fake PayPal login, a fake virus pop-up, and hidden script scams.

## Verification & Chrome Web Store Packaging

```bash
npm run typecheck
npm test
npm run build
npm run package:store
```

`npm run package:store` builds without `.js.map` source maps, validates Chrome Web Store manifest limits, and writes a ready-to-upload zip to `apps/extension/release/scam-shield-v<version>.zip`. See [`PRIVACY.md`](PRIVACY.md) for the public privacy policy.
