import type {
  ActionButtonSample,
  CodeInspectionInput,
  FormSignalsInput,
  InlineHandlerSample,
  LinkSample,
  PageBehaviorInput,
  ScanEmailRequest,
} from '@scam-shield/protocol';
import { extractTargetUrlFromHandler } from '@scam-shield/core/rules';

export const DOWNLOAD_CTA_REGEX =
  /\b(download|install|update\s+now|get\s+now|clean\s+now|fix\s+now|start\s+download|free\s+download)\b/i;

export const AD_CONTAINER_SELECTOR = [
  '[data-scam-shield-ad]',
  '[data-ad]',
  '[data-ad-slot]',
  'ins.adsbygoogle',
  '[aria-label*="sponsored" i]',
  '[aria-label*="advertisement" i]',
  '[class*="ad-banner" i]',
  '[class*="sponsored-ad" i]',
  '[id*="ad-banner" i]',
].join(', ');

const ISOLATED_ITEM_SELECTOR = [
  AD_CONTAINER_SELECTOR,
  '[data-email-item]',
  '[data-message-id]',
  'tr.zA',
  '[aria-label="Reading Pane"]',
  '[data-scam-shield-host]',
].join(', ');

const INLINE_EVENT_ATTRS = [
  'onclick',
  'onsubmit',
  'onload',
  'onerror',
  'onmousedown',
  'onpointerdown',
  'onmouseover',
] as const;

const BUTTON_SELECTOR = 'button, input[type="button"], input[type="submit"], [role="button"]';

export function resolveMaybeUrl(raw: string | null | undefined, baseUrl: string): string | null {
  const trimmed = raw?.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;
  if (/^(javascript|vbscript|data):/i.test(trimmed)) return trimmed.slice(0, 2000);
  try {
    return new URL(trimmed, baseUrl).href.slice(0, 2000);
  } catch {
    return null;
  }
}

export function extractButtonSample(
  el: HTMLElement,
  id: string,
  baseUrl: string,
): ActionButtonSample {
  const tag = el.tagName.toLowerCase();
  const typeAttr = (el.getAttribute('type') ?? '').toLowerCase();
  const rawValue = el instanceof HTMLInputElement ? el.value : '';
  const label = (
    rawValue ||
    el.innerText ||
    el.textContent ||
    el.getAttribute('aria-label') ||
    el.getAttribute('title') ||
    ''
  )
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 400);

  const inlineHandlerCode = el.getAttribute('onclick')?.trim().slice(0, 2000) || null;
  const formActionAttr = el.getAttribute('formaction');
  const dataHrefAttr =
    el.getAttribute('data-href') ??
    el.getAttribute('data-url') ??
    el.getAttribute('data-link') ??
    el.getAttribute('data-redirect');

  let parentFormAction: string | null = null;
  const isSubmit =
    (tag === 'input' && typeAttr === 'submit') ||
    (tag === 'button' && (typeAttr === '' || typeAttr === 'submit'));
  if (isSubmit) {
    const form = el.closest('form');
    parentFormAction = form?.getAttribute('action') ?? null;
  }

  const targetUrl =
    resolveMaybeUrl(formActionAttr, baseUrl) ??
    resolveMaybeUrl(dataHrefAttr, baseUrl) ??
    extractTargetUrlFromHandler(inlineHandlerCode, baseUrl) ??
    resolveMaybeUrl(parentFormAction, baseUrl);

  const opensNewWindow =
    Boolean(inlineHandlerCode && /\bwindow\.open\s*\(/i.test(inlineHandlerCode)) ||
    el.getAttribute('formtarget') === '_blank' ||
    el.getAttribute('data-target') === '_blank';

  const actionKind: ActionButtonSample['actionKind'] =
    isSubmit ? 'form_submit' : tag === 'button' || tag === 'input' ? 'button' : 'role_button';

  return {
    id,
    label,
    actionKind,
    targetUrl,
    opensNewWindow,
    insideAdContainer: el.closest(AD_CONTAINER_SELECTOR) !== null,
    inlineHandlerCode,
  };
}

export function collectInteractiveButtons(
  baseUrl: string,
  nextId: (prefix: string) => string,
): { element: HTMLElement; sample: ActionButtonSample }[] {
  const nodes = Array.from(document.querySelectorAll<HTMLElement>(BUTTON_SELECTOR));
  const out: { element: HTMLElement; sample: ActionButtonSample }[] = [];

  for (const el of nodes) {
    if (el.closest('[data-scam-shield-host]')) continue;
    // Skip elements that wrap or sit inside an <a> already scanned as a link unless they have an onclick handler
    if (el.closest('a[href]') && !el.hasAttribute('onclick') && !el.hasAttribute('formaction')) {
      continue;
    }
    const sample = extractButtonSample(el, nextId('btn'), baseUrl);
    if (!sample.targetUrl && !sample.inlineHandlerCode) continue;
    out.push({ element: el, sample });
    if (out.length >= 40) break;
  }
  return out;
}

export function collectFormSignals(): FormSignalsInput {
  const inputs = Array.from(document.querySelectorAll('input, textarea'));
  let hasPasswordInput = false;
  let hasCreditCardInput = false;
  let hasSsnOrIdInput = false;
  let hasSeedPhraseInput = false;

  for (const el of inputs) {
    if (el.closest('[data-scam-shield-host]')) continue;
    const type = (el.getAttribute('type') ?? '').toLowerCase();
    const ac = (el.getAttribute('autocomplete') ?? '').toLowerCase();
    const meta = [
      el.getAttribute('name') ?? '',
      el.getAttribute('id') ?? '',
      el.getAttribute('placeholder') ?? '',
      el.getAttribute('aria-label') ?? '',
    ]
      .join(' ')
      .toLowerCase();

    if (type === 'password' || ac.includes('password')) {
      hasPasswordInput = true;
    }
    if (
      ac.startsWith('cc-') ||
      /\b(card[-_\s]?number|cvv|cvc|expir|credit[-_\s]?card)\b/.test(meta)
    ) {
      hasCreditCardInput = true;
    }
    if (/\b(ssn|social[-_\s]?security|tax[-_\s]?id|national[-_\s]?id)\b/.test(meta)) {
      hasSsnOrIdInput = true;
    }
    if (/\b(seed[-_\s]?phrase|recovery[-_\s]?phrase|mnemonic|12[-_\s]?words|24[-_\s]?words)\b/.test(meta)) {
      hasSeedPhraseInput = true;
    }
  }

  const formActions: string[] = [];
  for (const form of Array.from(document.querySelectorAll('form')).slice(0, 20)) {
    const rawAction = form.getAttribute('action')?.trim();
    if (!rawAction || rawAction.startsWith('#')) continue;
    try {
      formActions.push(new URL(rawAction, window.location.href).href);
    } catch {
      // ignore unparseable relative action
    }
  }

  return {
    hasPasswordInput,
    hasCreditCardInput,
    hasSsnOrIdInput,
    hasSeedPhraseInput,
    formActions,
  };
}

export function collectBehaviorSignals(): PageBehaviorInput {
  const isPopupWindow =
    window.opener !== null &&
    (window.outerWidth < 900 || window.outerHeight < 700 || window.history.length <= 1);
  const hasBeforeUnloadTrap =
    document.body?.hasAttribute('onbeforeunload') === true || window.onbeforeunload !== null;
  const hasRightClickDisabled =
    document.body?.getAttribute('oncontextmenu')?.includes('return false') === true ||
    document.documentElement.getAttribute('oncontextmenu')?.includes('return false') === true;
  const hasAutoPlayingAudio = Array.from(document.querySelectorAll('audio, video')).some((m) => {
    const media = m as HTMLMediaElement;
    return media.autoplay || (!media.paused && !media.muted && media.tagName === 'AUDIO');
  });
  const hasFullscreenOverlayPrompt =
    document.fullscreenElement !== null ||
    document.querySelector('[data-scareware-trap], [data-fullscreen-lock]') !== null;

  return {
    isPopupWindow,
    hasBeforeUnloadTrap,
    hasFullscreenOverlayPrompt,
    hasAutoPlayingAudio,
    hasRightClickDisabled,
  };
}

function isStealthHidden(el: HTMLElement): boolean {
  // Ignore inputs inside closed dialogs, modals, or explicitly aria-hidden regions
  // (e.g. Stack Overflow's closed signup modal uses visibility: hidden on a normal 248x20px input).
  if (el.closest('[hidden], [role="dialog"][aria-hidden="true"], .modal[aria-hidden="true"]')) {
    return false;
  }
  const style = window.getComputedStyle(el);
  if (style.display === 'none') {
    return false;
  }
  const opacity = Number.parseFloat(style.opacity);
  const rect = el.getBoundingClientRect();
  // Stealth autofill traps render an active input at ~0 opacity, tiny 0..2px size, or far off-screen
  // while the surrounding form is visible.
  if (!Number.isNaN(opacity) && opacity < 0.05) return true;
  if (rect.width <= 2 || rect.height <= 2) return true;
  if (rect.right < -200 || rect.bottom < -200 || rect.left < -500) return true;
  return false;
}

export function collectCodeInspection(
  baseUrl: string,
  nextId: (prefix: string) => string,
): CodeInspectionInput {
  // 1. Inline <script> blocks and external <script src> URLs
  const inlineScriptExcerpts: string[] = [];
  const externalScriptUrls: string[] = [];

  for (const script of Array.from(document.querySelectorAll('script'))) {
    const type = (script.getAttribute('type') ?? '').trim().toLowerCase();
    if (
      type &&
      type !== 'text/javascript' &&
      type !== 'application/javascript' &&
      type !== 'module'
    ) {
      continue;
    }
    const src = script.getAttribute('src')?.trim();
    if (src) {
      if (externalScriptUrls.length < 40) {
        const resolved = resolveMaybeUrl(src, baseUrl);
        if (resolved) externalScriptUrls.push(resolved);
      }
      continue;
    }
    const code = (script.textContent ?? '').trim();
    if (code.length >= 12 && inlineScriptExcerpts.length < 20) {
      inlineScriptExcerpts.push(code.slice(0, 6000));
    }
  }

  // 2. Inline event handler attributes (`onclick`, `onsubmit`, `onload`, etc.)
  const inlineEventHandlers: InlineHandlerSample[] = [];
  const handlerSelector = INLINE_EVENT_ATTRS.map((attr) => `[${attr}]`).join(', ');
  for (const el of Array.from(document.querySelectorAll<HTMLElement>(handlerSelector))) {
    if (el.closest('[data-scam-shield-host]')) continue;
    for (const attr of INLINE_EVENT_ATTRS) {
      const code = el.getAttribute(attr)?.trim();
      if (!code || code.length < 6) continue;
      inlineEventHandlers.push({
        tag: el.tagName.toLowerCase().slice(0, 40),
        event: attr,
        label: (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 200),
        code: code.slice(0, 2000),
      });
      if (inlineEventHandlers.length >= 40) break;
    }
    if (inlineEventHandlers.length >= 40) break;
  }

  // 3. <meta http-equiv="refresh" content="0;url=...">
  const metaRefreshUrls: string[] = [];
  for (const meta of Array.from(document.querySelectorAll('meta[http-equiv]'))) {
    if ((meta.getAttribute('http-equiv') ?? '').toLowerCase() !== 'refresh') continue;
    const content = meta.getAttribute('content') ?? '';
    const match = content.match(/url\s*=\s*['"]?([^'"\s;]+)/i);
    const resolved = resolveMaybeUrl(match?.[1], baseUrl);
    if (resolved && metaRefreshUrls.length < 5) {
      metaRefreshUrls.push(resolved);
    }
  }

  // 4. Hidden iframes loading external URLs
  const hiddenIframeUrls: string[] = [];
  for (const iframe of Array.from(document.querySelectorAll<HTMLIFrameElement>('iframe'))) {
    if (iframe.closest('[data-scam-shield-host]')) continue;
    const rawSrc = iframe.getAttribute('src')?.trim();
    if (!rawSrc || rawSrc === 'about:blank') continue;
    const style = window.getComputedStyle(iframe);
    const rect = iframe.getBoundingClientRect();
    const opacity = Number.parseFloat(style.opacity);
    const hidden =
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      (!Number.isNaN(opacity) && opacity < 0.05) ||
      rect.width <= 2 ||
      rect.height <= 2 ||
      rect.right < -100 ||
      rect.bottom < -100;
    if (hidden) {
      const resolved = resolveMaybeUrl(rawSrc, baseUrl);
      if (resolved && hiddenIframeUrls.length < 20) {
        hiddenIframeUrls.push(resolved);
      }
    }
  }

  // 5. Stealth hidden password / credit-card / SSN autofill traps
  let hiddenSensitiveInputsCount = 0;
  for (const input of Array.from(document.querySelectorAll<HTMLInputElement>('input'))) {
    if (input.closest('[data-scam-shield-host]')) continue;
    const type = (input.getAttribute('type') ?? '').toLowerCase();
    if (type === 'hidden') continue;
    const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
    const meta = `${input.name} ${input.id} ${input.placeholder}`.toLowerCase();
    const sensitive =
      type === 'password' ||
      ac.includes('password') ||
      ac.startsWith('cc-') ||
      /\b(card[-_\s]?number|cvv|cvc|ssn|social[-_\s]?security)\b/.test(meta);
    if (sensitive && isStealthHidden(input)) {
      hiddenSensitiveInputsCount += 1;
    }
  }

  // 6. Invisible full-viewport clickjacking overlays
  let invisibleClickOverlayCount = 0;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  if (vw > 200 && vh > 200) {
    for (const el of Array.from(document.querySelectorAll<HTMLElement>('a, div, button, iframe'))) {
      if (el.closest('[data-scam-shield-host]')) continue;
      const style = window.getComputedStyle(el);
      if (style.position !== 'fixed' && style.position !== 'absolute') continue;
      if (style.pointerEvents === 'none' || style.display === 'none') continue;
      const opacity = Number.parseFloat(style.opacity);
      if (Number.isNaN(opacity) || opacity >= 0.05) continue;
      const z = Number.parseInt(style.zIndex, 10);
      if (Number.isNaN(z) || z < 10) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width >= vw * 0.55 && rect.height >= vh * 0.55) {
        const clickable =
          el.tagName === 'A' ||
          el.tagName === 'BUTTON' ||
          el.tagName === 'IFRAME' ||
          el.hasAttribute('onclick') ||
          style.cursor === 'pointer';
        if (clickable) {
          invisibleClickOverlayCount += 1;
        }
      }
    }
  }

  // 7. Interactive buttons with resolved URLs or click handlers
  const buttons = collectInteractiveButtons(baseUrl, nextId).map((item) => item.sample);

  return {
    inlineScriptExcerpts,
    externalScriptUrls,
    inlineEventHandlers,
    metaRefreshUrls,
    hiddenIframeUrls,
    hiddenSensitiveInputsCount,
    invisibleClickOverlayCount,
    buttons,
  };
}

export function extractPageTextOutsideIsolatedItems(maxChars: number): string {
  const body = document.body;
  if (!body) return '';
  const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const parent = node.parentElement;
      if (!parent) return NodeFilter.FILTER_REJECT;
      const tag = parent.tagName;
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') {
        return NodeFilter.FILTER_REJECT;
      }
      const isolated = parent.closest(ISOLATED_ITEM_SELECTOR);
      if (isolated && isolated !== body && isolated !== document.documentElement) {
        return NodeFilter.FILTER_REJECT;
      }
      return NodeFilter.FILTER_ACCEPT;
    },
  });

  const parts: string[] = [];
  let length = 0;
  let current = walker.nextNode();
  while (current && length < maxChars) {
    const chunk = (current.nodeValue ?? '').replace(/\s+/g, ' ').trim();
    if (chunk) {
      parts.push(chunk);
      length += chunk.length + 1;
    }
    current = walker.nextNode();
  }
  return parts.join(' ').slice(0, maxChars);
}

export function tryCaptureSameOriginImage(img: HTMLImageElement): string | null {
  if (!img.complete || img.naturalWidth < 60 || img.naturalHeight < 40) return null;
  try {
    const canvas = document.createElement('canvas');
    const maxDim = 256;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const dataUrl = canvas.toDataURL('image/jpeg', 0.7);
    return dataUrl.startsWith('data:image/jpeg;base64,') ? dataUrl : null;
  } catch {
    return null;
  }
}

function collectLinksFromContainer(
  container: HTMLElement,
  nextId: (prefix: string) => string,
): LinkSample[] {
  const anchors = Array.from(container.querySelectorAll<HTMLAnchorElement>('a[href]')).slice(0, 20);
  const out: LinkSample[] = [];
  for (const a of anchors) {
    const raw = a.getAttribute('href')?.trim() ?? '';
    if (!raw || raw.startsWith('#') || raw.startsWith('mailto:')) continue;
    const text = (a.innerText || a.textContent || '').replace(/\s+/g, ' ').trim();
    out.push({
      id: nextId('elink'),
      href: a.href.slice(0, 2000),
      anchorText: text.slice(0, 400),
      title: a.title ? a.title.slice(0, 200) : null,
      looksLikeDownloadButton: DOWNLOAD_CTA_REGEX.test(text),
      insideAdContainer: false,
    });
  }
  return out;
}

export function extractWebmailItems(
  scannedEmailElements: WeakSet<HTMLElement>,
  nextId: (prefix: string) => string,
): { element: HTMLElement; request: ScanEmailRequest }[] {
  const host = window.location.hostname.toLowerCase();
  const items: { element: HTMLElement; request: ScanEmailRequest }[] = [];

  for (const el of Array.from(document.querySelectorAll<HTMLElement>('[data-email-item]'))) {
    if (scannedEmailElements.has(el)) continue;
    items.push({
      element: el,
      request: {
        pageUrl: window.location.href,
        provider: 'generic',
        itemId: nextId('email'),
        senderName: (el.dataset['senderName'] ?? '').slice(0, 280),
        senderEmail: (el.dataset['senderEmail'] ?? '').slice(0, 300),
        replyToEmail: el.dataset['replyTo'] ? el.dataset['replyTo'].slice(0, 300) : null,
        subject: (el.dataset['subject'] ?? '').slice(0, 480),
        bodyExcerpt: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 2500),
        links: collectLinksFromContainer(el, nextId),
      },
    });
  }

  if (host === 'mail.google.com') {
    for (const msgEl of Array.from(document.querySelectorAll<HTMLElement>('[data-message-id]'))) {
      if (scannedEmailElements.has(msgEl)) continue;
      const senderEl = msgEl.querySelector<HTMLElement>('span[email]');
      const senderEmail = senderEl?.getAttribute('email') ?? '';
      const senderName = senderEl?.getAttribute('name') ?? senderEl?.innerText ?? '';
      const subjectEl = document.querySelector<HTMLElement>('h2.hP');
      const bodyEl = msgEl.querySelector<HTMLElement>('.a3s') ?? msgEl;
      const bodyText = (bodyEl.innerText || '').replace(/\s+/g, ' ').trim();
      if (!senderEmail && bodyText.length < 20) continue;

      items.push({
        element: msgEl,
        request: {
          pageUrl: window.location.href,
          provider: 'gmail',
          itemId: nextId('gmail-msg'),
          senderName: senderName.slice(0, 280),
          senderEmail: senderEmail.slice(0, 300),
          replyToEmail: null,
          subject: (subjectEl?.innerText ?? '').slice(0, 480),
          bodyExcerpt: bodyText.slice(0, 3000),
          links: collectLinksFromContainer(bodyEl, nextId),
        },
      });
    }

    for (const row of Array.from(document.querySelectorAll<HTMLElement>('tr.zA')).slice(0, 25)) {
      if (scannedEmailElements.has(row)) continue;
      const senderEl = row.querySelector<HTMLElement>('span[email]');
      const senderEmail = senderEl?.getAttribute('email') ?? '';
      const senderName = senderEl?.getAttribute('name') ?? senderEl?.innerText ?? '';
      const subject = row.querySelector<HTMLElement>('.bog')?.innerText ?? '';
      const snippet = row.querySelector<HTMLElement>('.y2')?.innerText ?? '';
      if (!senderEmail && !subject) continue;

      items.push({
        element: row,
        request: {
          pageUrl: window.location.href,
          provider: 'gmail',
          itemId: nextId('gmail-row'),
          senderName: senderName.slice(0, 280),
          senderEmail: senderEmail.slice(0, 300),
          replyToEmail: null,
          subject: subject.slice(0, 480),
          bodyExcerpt: snippet.slice(0, 1000),
          links: [],
        },
      });
    }
  }

  if (
    host === 'outlook.live.com' ||
    host === 'outlook.office.com' ||
    host === 'outlook.office365.com'
  ) {
    const pane = document.querySelector<HTMLElement>('[aria-label="Reading Pane"]');
    if (pane && !scannedEmailElements.has(pane)) {
      const bodyText = (pane.innerText || '').replace(/\s+/g, ' ').trim();
      const emailMatch = bodyText.match(/([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i);
      const heading = pane.querySelector<HTMLElement>('[role="heading"]')?.innerText ?? '';
      if (bodyText.length >= 30) {
        items.push({
          element: pane,
          request: {
            pageUrl: window.location.href,
            provider: 'outlook',
            itemId: nextId('outlook-msg'),
            senderName: heading.slice(0, 280),
            senderEmail: (emailMatch?.[1] ?? '').slice(0, 300),
            replyToEmail: null,
            subject: heading.slice(0, 480),
            bodyExcerpt: bodyText.slice(0, 3000),
            links: collectLinksFromContainer(pane, nextId),
          },
        });
      }
    }
  }

  return items;
}
