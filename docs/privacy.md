---
title: Scam Shield Privacy Policy
---

# Scam Shield Privacy Policy

**Last updated:** December 10, 2026

Scam Shield is an offline Chrome extension that detects and blocks scams directly inside your browser. It has no backend server, requires no account, collects no analytics or usage tracking, and never transmits your browsing history, webpage contents, emails, links, or screenshots off your computer.

## 1. Data Processed Locally on Your Device

To check whether a webpage, pop-up, link, button, ad, or webmail message looks like a scam, Scam Shield inspects the following information **strictly locally inside Chrome**:

- **Page URLs, titles, and visible text excerpts** to check for lookalike domains and phishing wording.
- **Link and button labels and destinations** to catch misleading links or disguised downloads.
- **Form structure indicators** (such as whether a password, payment card, or recovery-phrase input exists on the page). Scam Shield does **not** read, log, or store passwords or values you type into form fields.
- **Basic page script structure** (such as hidden inputs, invisible click overlays, or clipboard-hijack patterns).
- **Temporary visible-tab screenshots** on suspicious pages, login forms, or pop-ups so the local visual AI model can spot fake login screens or scareware warnings. Screenshots are analyzed in memory inside Chrome's hidden offscreen page and immediately discarded—they are never saved to disk or sent anywhere.

## 2. Data Stored Locally in Your Browser

Scam Shield stores only the following data on your own computer:

- **Extension settings, trusted domains, and blocked domains** in Chrome's local extension storage (`chrome.storage.local`).
- **Recent scan summaries** (up to 100 entries) in `chrome.storage.local` so you can review recent blocks in the Dashboard. Query strings and URL fragments (such as tokens or search parameters) are stripped before saving.
- **Local AI model files (~119 MB)** in Chrome's Origin Private File System (`navigator.storage`) after you download them or import them from a local folder.

You can delete your scan history or stored AI models at any time from the Scam Shield Dashboard, or remove all stored extension data by uninstalling Scam Shield from Chrome.

## 3. Network Requests

- **During normal browsing and scanning:** Scam Shield makes **zero network requests**. All rules and AI models run offline inside Chrome.
- **Optional one-time model download:** If you click **Download** on the Scam Shield Models page, Chrome downloads static AI model weight and tokenizer files directly from Hugging Face (`https://huggingface.co` and its file delivery servers) into your browser's local storage. No browsing history, webpage content, or personal information is included in those requests; Hugging Face receives only standard web request metadata (such as your IP address and browser user agent) subject to [Hugging Face's Privacy Policy](https://huggingface.co/privacy).
- **Zero-network option:** Instead of clicking Download, you can click **Choose local folder** on the Models page to import the model files from disk with zero network activity.

## 4. Data Sharing and Sale

Scam Shield does **not** collect, sell, rent, transfer, or share user data with any third parties, advertisers, or data brokers.

## 5. Chrome Permissions Explained

- **Access to all websites (`<all_urls>`):** Needed to inspect webpages, links, buttons, ads, webmail, and temporary visible-tab screenshots locally and display blocking overlays.
- **Tabs (`tabs`):** Needed to track each tab's scan verdict and close a tab when you click **Close this tab**.
- **Offscreen document (`offscreen`):** Needed to run the bundled WebAssembly AI engine in a hidden browser page while staying offline.
- **Scripting (`scripting`):** Needed to inject the scanner into tabs that were already open when you installed Scam Shield or clicked rescan.
- **Storage (`storage`):** Needed to save your preferences, trusted/blocked domain lists, and sanitized local scan history.

## 6. Changes and Contact

If this policy changes in a future version of Scam Shield, the updated version will be published at this same URL with a new "Last updated" date.

For privacy questions or support, please open an issue at [github.com/mrodhansen/scam-shield/issues](https://github.com/mrodhansen/scam-shield/issues) or use the support contact listed on the Scam Shield Chrome Web Store page.
