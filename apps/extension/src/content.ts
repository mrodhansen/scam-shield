import {
  DEFAULT_BLOCK_THRESHOLD,
  DEFAULT_WARN_THRESHOLD,
  type LinkSample,
  type ScanAdOrImageRequest,
  type ScanPageRequest,
  type ScanVerdict,
} from '@scam-shield/protocol';
import { analyzePage, isAnyOfficialBrandHost, safeParseUrl } from '@scam-shield/core/rules';
import { fuseVerdict, makeSkippedModelSummary } from '@scam-shield/core/fusion';
import {
  AD_CONTAINER_SELECTOR,
  DOWNLOAD_CTA_REGEX,
  collectBehaviorSignals,
  collectCodeInspection,
  collectFormSignals,
  collectInteractiveButtons,
  extractPageTextOutsideIsolatedItems,
  extractWebmailItems,
  tryCaptureSameOriginImage,
} from './inspect.js';
import {
  buildBlockedControlCoverHost,
  buildBlockedItemCoverHost,
  buildControlInspectionModalHost,
  buildFullTabShieldHost,
  buildReblockCornerHost,
  buildWarningInlineButtonHost,
  initExtensionThemeSync,
  untrackThemeRoot,
} from './ui.js';

const BLOCKED_EVENTS: readonly (keyof WindowEventMap)[] = [
  'pointerdown',
  'pointerup',
  'mousedown',
  'mouseup',
  'click',
  'dblclick',
  'contextmenu',
  'keydown',
  'keyup',
  'keypress',
  'submit',
  'touchstart',
  'touchend',
  'wheel',
  'focusin',
];

initExtensionThemeSync();

let tabShieldHost: HTMLDivElement | null = null;
let tabShieldThemeRoot: HTMLDivElement | null = null;
let tabShieldVerdict: ScanVerdict | null = null;
let lastBlockedPageVerdict: ScanVerdict | null = null;
let tabShieldLocked = false;
let tabShieldUnlockedUrl: string | null = null;

let reblockCornerHost: HTMLDivElement | null = null;
let reblockCornerThemeRoot: HTMLDivElement | null = null;

let confirmModalHost: HTMLDivElement | null = null;
let confirmModalThemeRoot: HTMLDivElement | null = null;

let lastScannedUrl = '';
let idCounter = 0;

let scannedLinkElements = new WeakSet<HTMLAnchorElement>();
const linkVerdicts = new WeakMap<HTMLAnchorElement, ScanVerdict>();
const unlockedLinks = new WeakSet<HTMLAnchorElement>();
const linkListenersAttached = new WeakSet<HTMLAnchorElement>();

let scannedButtonElements = new WeakSet<HTMLElement>();
const buttonVerdicts = new WeakMap<HTMLElement, ScanVerdict>();
const unlockedButtons = new WeakSet<HTMLElement>();
const buttonListenersAttached = new WeakSet<HTMLElement>();

let scannedEmailElements = new WeakSet<HTMLElement>();
let scannedAdElements = new WeakSet<HTMLElement>();

interface FloatingItemOverlay {
  kind: 'container' | 'control';
  target: HTMLElement;
  host: HTMLDivElement;
  themeRoot: HTMLDivElement;
  verdict: ScanVerdict;
  unlocked: boolean;
  onRelock?: () => void;
}

const activeItemOverlays: FloatingItemOverlay[] = [];
const activeWarningBadges: { host: HTMLSpanElement; themeRoot: HTMLSpanElement }[] = [];

function nextId(prefix: string): string {
  idCounter += 1;
  return `${prefix}-${idCounter}`;
}

function sendRuntimeMessage<T>(message: unknown): Promise<T> {
  return new Promise((resolve, reject) => {
    try {
      chrome.runtime.sendMessage(message, (response: T) => {
        const lastErr = chrome.runtime.lastError;
        if (lastErr) {
          reject(new Error(lastErr.message));
          return;
        }
        resolve(response);
      });
    } catch (err) {
      reject(err);
    }
  });
}

function isEventInsideOurHosts(event: Event): boolean {
  const path = event.composedPath();
  if (tabShieldHost && path.includes(tabShieldHost)) return true;
  if (confirmModalHost && path.includes(confirmModalHost)) return true;
  if (reblockCornerHost && path.includes(reblockCornerHost)) return true;
  return false;
}

function closeConfirmModal(): void {
  if (confirmModalHost) {
    confirmModalHost.remove();
    confirmModalHost = null;
  }
  if (confirmModalThemeRoot) {
    untrackThemeRoot(confirmModalThemeRoot);
    confirmModalThemeRoot = null;
  }
}

function globalInteractionBlocker(event: Event): void {
  if (!tabShieldLocked && !confirmModalHost) return;
  if (confirmModalHost && event.type === 'keydown' && (event as KeyboardEvent).key === 'Escape') {
    event.preventDefault();
    event.stopImmediatePropagation();
    closeConfirmModal();
    return;
  }
  if (isEventInsideOurHosts(event)) return;
  event.preventDefault();
  event.stopImmediatePropagation();
}

for (const eventName of BLOCKED_EVENTS) {
  window.addEventListener(eventName, globalInteractionBlocker, { capture: true, passive: false });
}

function removeReblockCornerIcon(): void {
  if (reblockCornerHost) {
    reblockCornerHost.remove();
    reblockCornerHost = null;
  }
  if (reblockCornerThemeRoot) {
    untrackThemeRoot(reblockCornerThemeRoot);
    reblockCornerThemeRoot = null;
  }
}

function shouldShowReblockCornerIcon(): boolean {
  if (tabShieldLocked) return false;
  if (lastBlockedPageVerdict && tabShieldUnlockedUrl === window.location.href) return true;
  return activeItemOverlays.some((entry) => entry.unlocked && entry.target.isConnected);
}

function renderReblockCornerIcon(): void {
  removeReblockCornerIcon();
  if (!shouldShowReblockCornerIcon()) return;

  const isTabMode = Boolean(
    lastBlockedPageVerdict && tabShieldUnlockedUrl === window.location.href,
  );
  const { host, themeRoot } = buildReblockCornerHost({
    title: isTabMode
      ? 'Click to re-block this scam page'
      : 'Click to re-block unlocked items on this page',
    label:
      isTabMode && lastBlockedPageVerdict
        ? `Re-block (${lastBlockedPageVerdict.score}%)`
        : 'Re-block',
    onClick: () => {
      if (lastBlockedPageVerdict && tabShieldUnlockedUrl === window.location.href) {
        tabShieldUnlockedUrl = null;
        removeReblockCornerIcon();
        renderFullTabShield(lastBlockedPageVerdict);
        void sendRuntimeMessage({ type: 'TAB_RELOCKED' }).catch(() => undefined);
        return;
      }

      for (const entry of activeItemOverlays) {
        if (entry.unlocked && entry.target.isConnected) {
          entry.unlocked = false;
          entry.onRelock?.();
          if (!entry.host.isConnected) {
            document.documentElement.appendChild(entry.host);
          }
          positionFloatingOverlay(entry);
        }
      }
      removeReblockCornerIcon();
    },
  });

  reblockCornerHost = host;
  reblockCornerThemeRoot = themeRoot;
  document.documentElement.appendChild(host);
}

function removeTabShield(): void {
  tabShieldLocked = false;
  tabShieldVerdict = null;
  if (tabShieldHost) {
    tabShieldHost.remove();
    tabShieldHost = null;
  }
  if (tabShieldThemeRoot) {
    untrackThemeRoot(tabShieldThemeRoot);
    tabShieldThemeRoot = null;
  }
}

function renderFullTabShield(verdict: ScanVerdict): void {
  lastBlockedPageVerdict = verdict;
  if (tabShieldUnlockedUrl === window.location.href) {
    renderReblockCornerIcon();
    return;
  }

  removeReblockCornerIcon();
  removeTabShield();

  tabShieldVerdict = verdict;
  tabShieldLocked = true;

  const { host, themeRoot } = buildFullTabShieldHost(verdict, {
    onShowAnyway: () => {
      tabShieldUnlockedUrl = window.location.href;
      removeTabShield();
      renderReblockCornerIcon();
      void Promise.all([scanVisibleLinks(), scanInteractiveButtons()]);
      void sendRuntimeMessage({ type: 'TAB_UNLOCKED', url: window.location.href }).catch(
        () => undefined,
      );
    },
    onCloseTab: () => {
      void sendRuntimeMessage({ type: 'CLOSE_CURRENT_TAB' }).catch(() => {
        window.close();
      });
    },
    onTrustDomain: async (hostname) => {
      const res = await sendRuntimeMessage<{ ok: boolean; error?: string }>({
        type: 'TRUST_DOMAIN',
        domain: hostname,
      });
      if (res.ok) {
        tabShieldUnlockedUrl = window.location.href;
        lastBlockedPageVerdict = null;
        removeTabShield();
        removeReblockCornerIcon();
      }
      return res;
    },
  });

  tabShieldHost = host;
  tabShieldThemeRoot = themeRoot;
  document.documentElement.appendChild(host);
}

function getTargetBoundingRect(target: HTMLElement): DOMRect {
  const rect = target.getBoundingClientRect();
  if (target.tagName === 'A') {
    const media = target.querySelector<HTMLElement>('img, picture, svg');
    if (media) {
      const mRect = media.getBoundingClientRect();
      if (mRect.width * mRect.height > rect.width * rect.height) {
        const left = Math.min(rect.left, mRect.left);
        const top = Math.min(rect.top, mRect.top);
        const right = Math.max(rect.right, mRect.right);
        const bottom = Math.max(rect.bottom, mRect.bottom);
        return new DOMRect(left, top, right - left, bottom - top);
      }
    }
  }
  return rect;
}

function positionFloatingOverlay(entry: FloatingItemOverlay): void {
  if (entry.unlocked || !entry.target.isConnected) {
    entry.host.style.display = 'none';
    return;
  }
  if (
    entry.kind === 'control' &&
    activeItemOverlays.some(
      (other) => other.kind === 'container' && !other.unlocked && other.target.contains(entry.target),
    )
  ) {
    entry.host.style.display = 'none';
    return;
  }
  const rect = getTargetBoundingRect(entry.target);
  if (rect.width < 4 || rect.height < 4) {
    entry.host.style.display = 'none';
    return;
  }
  if (
    rect.bottom <= 0 ||
    rect.top >= window.innerHeight ||
    rect.right <= 0 ||
    rect.left >= window.innerWidth
  ) {
    entry.host.style.display = 'none';
    return;
  }
  if (window.getComputedStyle(entry.target).visibility === 'hidden') {
    entry.host.style.display = 'none';
    return;
  }

  entry.host.style.display = 'block';
  entry.host.style.position = 'fixed';
  entry.host.style.boxSizing = 'border-box';
  entry.host.style.zIndex = '2147483640';
  entry.host.style.pointerEvents = 'auto';

  if (entry.kind === 'control') {
    const coverWidth = Math.max(rect.width + 4, 92);
    const coverHeight = Math.max(rect.height + 4, 24);
    const maxLeft = Math.max(2, window.innerWidth - coverWidth - 2);
    const left = Math.max(2, Math.min(rect.left - 2, maxLeft));
    const top = Math.max(2, rect.top - (coverHeight - rect.height) / 2);
    entry.host.style.top = `${top}px`;
    entry.host.style.left = `${left}px`;
    entry.host.style.width = `${coverWidth}px`;
    entry.host.style.height = `${coverHeight}px`;
  } else {
    entry.host.style.top = `${rect.top}px`;
    entry.host.style.left = `${rect.left}px`;
    entry.host.style.width = `${rect.width}px`;
    entry.host.style.height = `${rect.height}px`;
  }
}

let repositionScheduled = false;
function scheduleRepositionAll(): void {
  if (repositionScheduled) return;
  repositionScheduled = true;
  requestAnimationFrame(() => {
    repositionScheduled = false;
    for (const entry of activeItemOverlays) {
      positionFloatingOverlay(entry);
    }
  });
}

window.addEventListener('scroll', scheduleRepositionAll, { passive: true, capture: true });
window.addEventListener('resize', scheduleRepositionAll, { passive: true });
if (typeof ResizeObserver !== 'undefined') {
  const resizeObserver = new ResizeObserver(() => scheduleRepositionAll());
  resizeObserver.observe(document.documentElement);
}

function attachItemBlocker(target: HTMLElement, verdict: ScanVerdict, labelPrefix: string): void {
  if (activeItemOverlays.some((e) => e.target === target)) return;

  const compact = target.getBoundingClientRect().height < 68;
  let overlayEntry: FloatingItemOverlay | null = null;

  const { host, themeRoot } = buildBlockedItemCoverHost({
    verdict,
    labelPrefix,
    compact,
    onShow: () => {
      if (!overlayEntry) return;
      overlayEntry.unlocked = true;
      host.remove();
      renderReblockCornerIcon();
      scheduleRepositionAll();
    },
  });

  overlayEntry = {
    kind: 'container',
    target,
    host,
    themeRoot,
    verdict,
    unlocked: false,
  };

  positionFloatingOverlay(overlayEntry);
  document.documentElement.appendChild(host);
  activeItemOverlays.push(overlayEntry);
}

function openInspectionModal(options: Parameters<typeof buildControlInspectionModalHost>[0]): void {
  closeConfirmModal();
  const { host, themeRoot } = buildControlInspectionModalHost(options);
  confirmModalHost = host;
  confirmModalThemeRoot = themeRoot;
  document.documentElement.appendChild(host);
}

async function trustDomainAndRefresh(hostname: string): Promise<{ ok: boolean; error?: string }> {
  const res = await sendRuntimeMessage<{ ok: boolean; error?: string }>({
    type: 'TRUST_DOMAIN',
    domain: hostname,
  });
  if (res.ok) {
    clearAllItemDecorations();
    void runFullPass(true);
  }
  return res;
}

function attachLinkDecoration(anchor: HTMLAnchorElement, verdict: ScanVerdict): void {
  if (anchor.dataset['scamShieldBadged'] === 'true') return;
  anchor.dataset['scamShieldBadged'] = 'true';
  linkVerdicts.set(anchor, verdict);

  const isBlock = verdict.action === 'block_item';
  const openHref = (openInNewTab: boolean) => {
    if (openInNewTab) {
      window.open(anchor.href, '_blank', 'noopener,noreferrer');
    } else {
      window.location.assign(anchor.href);
    }
  };

  if (isBlock) {
    let overlayEntry: FloatingItemOverlay | null = null;

    const unlockAndReveal = () => {
      unlockedLinks.add(anchor);
      if (overlayEntry) {
        overlayEntry.unlocked = true;
        overlayEntry.host.remove();
      }
      renderReblockCornerIcon();
    };

    const openBlockedModal = (openInNewTab: boolean) => {
      const stored = linkVerdicts.get(anchor);
      if (!stored) return;
      openInspectionModal({
        tone: 'error',
        pillText: `Blocked Link · ${stored.score}%`,
        verdict: stored,
        primaryCloseLabel: 'Cancel — stay safe',
        proceedLabel: 'Open link anyway',
        revealLabel: 'Reveal link on page',
        onClose: closeConfirmModal,
        onProceed: () => {
          closeConfirmModal();
          unlockAndReveal();
          openHref(openInNewTab);
        },
        onReveal: () => {
          closeConfirmModal();
          unlockAndReveal();
        },
        onTrustDomain: trustDomainAndRefresh,
      });
    };

    if (!linkListenersAttached.has(anchor)) {
      linkListenersAttached.add(anchor);
      anchor.addEventListener(
        'click',
        (e) => {
          const currentVerdict = linkVerdicts.get(anchor);
          if (!currentVerdict || currentVerdict.action !== 'block_item') return;
          if (unlockedLinks.has(anchor)) return;
          e.preventDefault();
          e.stopImmediatePropagation();
          openBlockedModal(anchor.target === '_blank' || e.metaKey || e.ctrlKey);
        },
        { capture: true },
      );
    }

    const tall = getTargetBoundingRect(anchor).height >= 56;
    const { host, themeRoot } = buildBlockedControlCoverHost({
      verdict,
      kindLabel: 'link',
      tall,
      onInspect: () => openBlockedModal(anchor.target === '_blank'),
    });

    overlayEntry = {
      kind: 'control',
      target: anchor,
      host,
      themeRoot,
      verdict,
      unlocked: false,
      onRelock: () => {
        unlockedLinks.delete(anchor);
      },
    };

    positionFloatingOverlay(overlayEntry);
    document.documentElement.appendChild(host);
    activeItemOverlays.push(overlayEntry);
    return;
  }

  // Warning link: keep link uncovered and place clickable Warning button right next to it
  const openWarningModal = () => {
    const stored = linkVerdicts.get(anchor);
    if (!stored) return;
    openInspectionModal({
      tone: 'attention',
      pillText: `Link Warning · ${stored.score}%`,
      verdict: stored,
      primaryCloseLabel: 'Close',
      proceedLabel: 'Open link',
      onClose: closeConfirmModal,
      onProceed: () => {
        closeConfirmModal();
        openHref(anchor.target === '_blank');
      },
      onTrustDomain: trustDomainAndRefresh,
    });
  };

  const { host, themeRoot } = buildWarningInlineButtonHost({
    hostAttr: 'data-scam-shield-link-badge',
    verdict,
    kindLabel: 'link',
    onInspect: openWarningModal,
  });

  anchor.insertAdjacentElement('afterend', host);
  activeWarningBadges.push({ host, themeRoot });
}

function attachButtonDecoration(btnEl: HTMLElement, verdict: ScanVerdict): void {
  if (btnEl.dataset['scamShieldBadged'] === 'true') return;
  btnEl.dataset['scamShieldBadged'] = 'true';
  buttonVerdicts.set(btnEl, verdict);

  const isBlock = verdict.action === 'block_item';

  if (isBlock) {
    let overlayEntry: FloatingItemOverlay | null = null;

    const unlockAndReveal = () => {
      unlockedButtons.add(btnEl);
      if (overlayEntry) {
        overlayEntry.unlocked = true;
        overlayEntry.host.remove();
      }
      renderReblockCornerIcon();
    };

    const openBlockedModal = () => {
      const stored = buttonVerdicts.get(btnEl);
      if (!stored) return;
      openInspectionModal({
        tone: 'error',
        pillText: `Blocked Button · ${stored.score}%`,
        verdict: stored,
        primaryCloseLabel: 'Cancel — stay safe',
        proceedLabel: 'Run button anyway',
        revealLabel: 'Reveal button on page',
        onClose: closeConfirmModal,
        onProceed: () => {
          closeConfirmModal();
          unlockAndReveal();
          btnEl.click();
        },
        onReveal: () => {
          closeConfirmModal();
          unlockAndReveal();
        },
        onTrustDomain: trustDomainAndRefresh,
      });
    };

    if (!buttonListenersAttached.has(btnEl)) {
      buttonListenersAttached.add(btnEl);
      btnEl.addEventListener(
        'click',
        (e) => {
          const stored = buttonVerdicts.get(btnEl);
          if (!stored || stored.action !== 'block_item') return;
          if (unlockedButtons.has(btnEl)) return;
          e.preventDefault();
          e.stopImmediatePropagation();
          openBlockedModal();
        },
        { capture: true },
      );
    }

    const tall = btnEl.getBoundingClientRect().height >= 56;
    const { host, themeRoot } = buildBlockedControlCoverHost({
      verdict,
      kindLabel: 'button',
      tall,
      onInspect: openBlockedModal,
    });

    overlayEntry = {
      kind: 'control',
      target: btnEl,
      host,
      themeRoot,
      verdict,
      unlocked: false,
      onRelock: () => {
        unlockedButtons.delete(btnEl);
      },
    };

    positionFloatingOverlay(overlayEntry);
    document.documentElement.appendChild(host);
    activeItemOverlays.push(overlayEntry);
    return;
  }

  // Warning button: sit next to the button and open inspection modal on click
  const openWarningModal = () => {
    const stored = buttonVerdicts.get(btnEl);
    if (!stored) return;
    openInspectionModal({
      tone: 'attention',
      pillText: `Button Warning · ${stored.score}%`,
      verdict: stored,
      primaryCloseLabel: 'Close',
      proceedLabel: 'Run button',
      onClose: closeConfirmModal,
      onProceed: () => {
        closeConfirmModal();
        btnEl.click();
      },
      onTrustDomain: trustDomainAndRefresh,
    });
  };

  const { host, themeRoot } = buildWarningInlineButtonHost({
    hostAttr: 'data-scam-shield-btn-badge',
    verdict,
    kindLabel: 'button',
    onInspect: openWarningModal,
  });

  btnEl.insertAdjacentElement('afterend', host);
  activeWarningBadges.push({ host, themeRoot });
}

function clearAllItemDecorations(): void {
  for (const entry of activeItemOverlays.splice(0)) {
    entry.host.remove();
    untrackThemeRoot(entry.themeRoot);
  }
  for (const badge of activeWarningBadges.splice(0)) {
    badge.host.remove();
    untrackThemeRoot(badge.themeRoot);
  }
  for (const el of document.querySelectorAll<HTMLElement>('[data-scam-shield-badged]')) {
    delete el.dataset['scamShieldBadged'];
  }
  scannedLinkElements = new WeakSet<HTMLAnchorElement>();
  scannedButtonElements = new WeakSet<HTMLElement>();
  scannedEmailElements = new WeakSet<HTMLElement>();
  scannedAdElements = new WeakSet<HTMLElement>();
}

function buildPageRequest(includeVision: boolean): ScanPageRequest {
  const url = window.location.href;
  return {
    url,
    title: document.title.slice(0, 500),
    textExcerpt: extractPageTextOutsideIsolatedItems(4000),
    forms: collectFormSignals(),
    behavior: collectBehaviorSignals(),
    code: collectCodeInspection(url, nextId),
    screenshotDataUrl: null,
    includeVision,
  };
}

async function scanCurrentPage(force = false): Promise<void> {
  const url = window.location.href;
  if (!force && url === lastScannedUrl) return;
  lastScannedUrl = url;

  const request = buildPageRequest(true);

  const parsed = safeParseUrl(url);
  const instantVerdict = fuseVerdict({
    id: nextId('instant'),
    targetKind: request.behavior.isPopupWindow ? 'popup' : 'page',
    itemId: null,
    url,
    hostname: parsed.hostname,
    allowlisted: false,
    blocklisted: false,
    isOfficialTrustedBrandHost: parsed.hostname
      ? isAnyOfficialBrandHost(parsed.hostname) !== null
      : false,
    ruleSignals: analyzePage(request),
    modelSignals: [],
    textModel: makeSkippedModelSummary('skipped_not_loaded'),
    visionModel: makeSkippedModelSummary('skipped_not_loaded'),
    thresholds: {
      blockThreshold: DEFAULT_BLOCK_THRESHOLD,
      warnThreshold: DEFAULT_WARN_THRESHOLD,
    },
    totalLatencyMs: 0.5,
  });

  if (instantVerdict.action === 'block_tab') {
    renderFullTabShield(instantVerdict);
  }

  try {
    const res = await sendRuntimeMessage<{
      ok: boolean;
      verdict?: ScanVerdict;
      alreadyUnlocked?: boolean;
    }>({ type: 'SCAN_PAGE', payload: request });

    if (!res.ok || !res.verdict) return;

    if (res.verdict.allowlisted) {
      lastBlockedPageVerdict = null;
      removeTabShield();
      removeReblockCornerIcon();
      return;
    }

    if (res.verdict.action === 'block_tab') {
      lastBlockedPageVerdict = res.verdict;
      if (res.alreadyUnlocked) {
        tabShieldUnlockedUrl = window.location.href;
        removeTabShield();
        renderReblockCornerIcon();
      } else {
        renderFullTabShield(res.verdict);
      }
    } else if (tabShieldLocked && res.verdict.action === 'allow') {
      lastBlockedPageVerdict = null;
      removeTabShield();
      removeReblockCornerIcon();
    }
  } catch {
    // Keep instant rule verdict active if service worker was temporarily unavailable.
  }
}

async function scanVisibleLinks(): Promise<void> {
  if (tabShieldLocked) return;
  const anchors = Array.from(document.querySelectorAll<HTMLAnchorElement>('a[href]'));
  const batch: { element: HTMLAnchorElement; sample: LinkSample }[] = [];

  for (const anchor of anchors) {
    if (scannedLinkElements.has(anchor)) continue;
    if (anchor.closest('[data-scam-shield-host]')) continue;
    const rawHref = anchor.getAttribute('href')?.trim() ?? '';
    if (
      !rawHref ||
      rawHref.startsWith('#') ||
      rawHref.startsWith('mailto:') ||
      rawHref.startsWith('tel:')
    ) {
      scannedLinkElements.add(anchor);
      continue;
    }

    const href = anchor.href || rawHref;
    scannedLinkElements.add(anchor);

    const anchorText = (anchor.innerText || anchor.textContent || '').replace(/\s+/g, ' ').trim();
    const insideAdContainer = anchor.closest(AD_CONTAINER_SELECTOR) !== null;
    const looksLikeDownloadButton = DOWNLOAD_CTA_REGEX.test(
      `${anchorText} ${anchor.getAttribute('aria-label') ?? ''} ${anchor.title}`,
    );

    batch.push({
      element: anchor,
      sample: {
        id: nextId('link'),
        href: href.slice(0, 2000),
        anchorText: anchorText.slice(0, 450),
        title: anchor.title ? anchor.title.slice(0, 280) : null,
        looksLikeDownloadButton,
        insideAdContainer,
      },
    });

    if (batch.length >= 50) break;
  }

  if (batch.length === 0) return;

  try {
    const res = await sendRuntimeMessage<{ ok: boolean; verdicts?: ScanVerdict[] }>({
      type: 'SCAN_LINKS',
      payload: {
        links: batch.map((b) => ({ pageUrl: window.location.href, link: b.sample })),
      },
    });
    if (!res.ok || !res.verdicts) return;
    const byId = new Map(res.verdicts.map((v) => [v.itemId, v]));
    for (const item of batch) {
      const verdict = byId.get(item.sample.id);
      if (!verdict) continue;
      if (verdict.action === 'block_item' || verdict.action === 'warn_item') {
        attachLinkDecoration(item.element, verdict);
      }
    }
  } catch {
    // Allow retries on future scans if background worker restarts.
  }
}

async function scanInteractiveButtons(): Promise<void> {
  if (tabShieldLocked) return;
  const collected = collectInteractiveButtons(window.location.href, nextId);
  const fresh = collected.filter((item) => !scannedButtonElements.has(item.element));
  for (const item of fresh) {
    scannedButtonElements.add(item.element);
  }
  if (fresh.length === 0) return;

  try {
    const res = await sendRuntimeMessage<{ ok: boolean; verdicts?: ScanVerdict[] }>({
      type: 'SCAN_BUTTONS',
      payload: {
        buttons: fresh.map((item) => ({ pageUrl: window.location.href, button: item.sample })),
      },
    });
    if (!res.ok || !res.verdicts) return;
    const byId = new Map(res.verdicts.map((v) => [v.itemId, v]));
    for (const item of fresh) {
      const verdict = byId.get(item.sample.id);
      if (!verdict) continue;
      if (verdict.action === 'block_item' || verdict.action === 'warn_item') {
        attachButtonDecoration(item.element, verdict);
      }
    }
  } catch {
    // Allow retries on future scans
  }
}

async function scanAdContainers(): Promise<void> {
  if (tabShieldLocked) return;
  const containers = Array.from(document.querySelectorAll<HTMLElement>(AD_CONTAINER_SELECTOR));

  for (const el of containers.slice(0, 15)) {
    if (scannedAdElements.has(el)) continue;
    scannedAdElements.add(el);

    const primaryLink = el.querySelector<HTMLAnchorElement>('a[href]');
    const primaryImg = el.querySelector<HTMLImageElement>('img');
    const textExcerpt = (el.innerText || el.textContent || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 1200);
    const imageDataUrl = primaryImg ? tryCaptureSameOriginImage(primaryImg) : null;

    if (!primaryLink && !imageDataUrl && textExcerpt.length < 8) continue;

    const payload: ScanAdOrImageRequest = {
      pageUrl: window.location.href,
      itemId: nextId('ad'),
      targetKind: 'ad',
      destinationUrl: primaryLink ? primaryLink.href.slice(0, 2000) : null,
      textExcerpt,
      imageDataUrl,
    };

    try {
      const res = await sendRuntimeMessage<{ ok: boolean; verdict?: ScanVerdict }>({
        type: 'SCAN_AD',
        payload,
      });
      if (res.ok && res.verdict && res.verdict.action === 'block_item') {
        attachItemBlocker(el, res.verdict, 'Ad');
      }
    } catch {
      // continue scanning other items
    }
  }
}

async function scanWebmail(): Promise<void> {
  if (tabShieldLocked) return;
  const emailItems = extractWebmailItems(scannedEmailElements, nextId);
  for (const item of emailItems) {
    scannedEmailElements.add(item.element);
    try {
      const res = await sendRuntimeMessage<{ ok: boolean; verdict?: ScanVerdict }>({
        type: 'SCAN_EMAIL',
        payload: item.request,
      });
      if (res.ok && res.verdict && res.verdict.action === 'block_item') {
        attachItemBlocker(item.element, res.verdict, 'Email');
      }
    } catch {
      // continue scanning other messages
    }
  }
}

async function runFullPass(force = false): Promise<void> {
  await scanCurrentPage(force);
  if (!tabShieldLocked) {
    await Promise.all([
      scanAdContainers(),
      scanWebmail(),
      scanVisibleLinks(),
      scanInteractiveButtons(),
    ]);
  }
}

// Re-attach full-tab shield or bottom-right Re-block icon if a scam script deletes them.
let mutationTimer: number | null = null;
const observer = new MutationObserver(() => {
  if (tabShieldLocked && tabShieldVerdict && (!tabShieldHost || !tabShieldHost.isConnected)) {
    renderFullTabShield(tabShieldVerdict);
    return;
  }
  if (
    !tabShieldLocked &&
    shouldShowReblockCornerIcon() &&
    (!reblockCornerHost || !reblockCornerHost.isConnected)
  ) {
    renderReblockCornerIcon();
  }
  if (mutationTimer !== null) window.clearTimeout(mutationTimer);
  mutationTimer = window.setTimeout(() => {
    mutationTimer = null;
    const urlChanged = window.location.href !== lastScannedUrl;
    if (urlChanged) {
      tabShieldUnlockedUrl = null;
      lastBlockedPageVerdict = null;
      removeReblockCornerIcon();
      clearAllItemDecorations();
      void runFullPass(true);
    } else {
      void Promise.all([
        scanAdContainers(),
        scanWebmail(),
        scanVisibleLinks(),
        scanInteractiveButtons(),
      ]);
      scheduleRepositionAll();
    }
  }, 450);
});

observer.observe(document.documentElement, { childList: true, subtree: true });

chrome.runtime.onMessage.addListener((msg: { type?: string }, _sender, sendResponse) => {
  if (msg?.type === 'FORCE_RESCAN') {
    tabShieldUnlockedUrl = null;
    lastBlockedPageVerdict = null;
    removeReblockCornerIcon();
    closeConfirmModal();
    clearAllItemDecorations();
    void runFullPass(true).then(() => sendResponse({ ok: true }));
    return true;
  }
  return false;
});

void runFullPass(true);
