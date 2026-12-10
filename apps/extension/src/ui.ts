import type { ScanVerdict } from '@scam-shield/protocol';

declare const __SHADOW_TAILWIND_CSS__: string;

export type ExtensionTheme = 'dark' | 'light';
const THEME_STORAGE_KEY = 'scamShieldTheme';

let currentTheme: ExtensionTheme = 'dark';
const activeThemeRoots = new Set<HTMLElement>();

function syncThemeRoots(): void {
  const isDark = currentTheme === 'dark';
  for (const el of activeThemeRoots) {
    el.classList.toggle('dark', isDark);
  }
}

export function initExtensionThemeSync(): void {
  try {
    chrome.storage.local.get([THEME_STORAGE_KEY], (items) => {
      const saved = items[THEME_STORAGE_KEY];
      currentTheme = saved === 'light' ? 'light' : 'dark';
      syncThemeRoots();
    });
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      const next = changes[THEME_STORAGE_KEY]?.newValue;
      if (next === 'dark' || next === 'light') {
        currentTheme = next;
        syncThemeRoots();
      }
    });
  } catch {
    // Default to dark theme if storage API is unavailable in a test context.
  }
}

export function untrackThemeRoot(themeRoot: HTMLElement): void {
  activeThemeRoots.delete(themeRoot);
}

export function createThemedShadowHost<T extends 'div' | 'span'>(
  tagName: T,
  options: {
    hostAttr: string;
    zIndexClass?: 'z-overlay' | 'z-itemOverlay';
    fullSize?: boolean;
  },
): {
  host: HTMLElementTagNameMap[T];
  root: ShadowRoot;
  themeRoot: HTMLElementTagNameMap[T];
  container: HTMLElementTagNameMap[T];
} {
  const host = document.createElement(tagName);
  host.setAttribute(options.hostAttr, 'true');
  const root = host.attachShadow({ mode: 'closed' });

  const styleEl = document.createElement('style');
  styleEl.textContent = __SHADOW_TAILWIND_CSS__;
  root.appendChild(styleEl);

  const themeRoot = document.createElement(tagName);
  const themeClasses: string[] = [];
  if (currentTheme === 'dark') themeClasses.push('dark');
  if (options.fullSize) themeClasses.push('block', 'h-full', 'w-full');
  else if (tagName === 'span') themeClasses.push('inline');
  themeRoot.className = themeClasses.join(' ');
  activeThemeRoots.add(themeRoot);
  root.appendChild(themeRoot);

  const container = document.createElement(tagName);
  const containerClasses = [
    'font-mono',
    'antialiased',
    'text-oc-text',
    'dark:text-oc-dark-text',
  ];
  if (options.fullSize) {
    containerClasses.push('block', 'h-full', 'w-full');
  } else if (tagName === 'div') {
    containerClasses.push('text-base', 'leading-normal');
  } else {
    containerClasses.push('inline');
  }
  if (options.zIndexClass) {
    containerClasses.push(options.zIndexClass);
  }
  container.className = containerClasses.join(' ');
  themeRoot.appendChild(container);

  return { host, root, themeRoot, container };
}

export function createShieldSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('class', 'h-3.5 w-3.5 shrink-0');

  const shieldPath = document.createElementNS(ns, 'path');
  shieldPath.setAttribute('d', 'M12 3l7 3v5c0 4.8-3 8.6-7 10-4-1.4-7-5.2-7-10V6l7-3z');
  const lockPath = document.createElementNS(ns, 'path');
  lockPath.setAttribute('d', 'M12 8v4m0 4h.01');
  svg.appendChild(shieldPath);
  svg.appendChild(lockPath);
  return svg;
}

export interface FullTabShieldCallbacks {
  onShowAnyway: () => void;
  onCloseTab: () => void;
  onTrustDomain: (hostname: string) => Promise<{ ok: boolean; error?: string }>;
}

export function buildFullTabShieldHost(
  verdict: ScanVerdict,
  callbacks: FullTabShieldCallbacks,
): { host: HTMLDivElement; themeRoot: HTMLDivElement } {
  const { host, themeRoot, container } = createThemedShadowHost('div', {
    hostAttr: 'data-scam-shield-host',
    zIndexClass: 'z-overlay',
  });

  const backdrop = document.createElement('div');
  backdrop.className =
    'fixed inset-0 z-overlay flex items-center justify-center bg-oc-bg/95 dark:bg-oc-dark-bg/95 backdrop-blur-sm p-6 overflow-y-auto';

  const card = document.createElement('div');
  card.className =
    'w-full max-w-md rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel shadow-2xl divide-y divide-oc-border dark:divide-oc-dark-border text-left';

  // Compact header: "Interaction Blocked" above "SCAM-SHIELD · BLOCKED 82% — POSSIBLE SCAM"
  const headerBar = document.createElement('div');
  headerBar.className = 'px-4 py-3 space-y-1';

  const topRow = document.createElement('div');
  topRow.className = 'flex items-center justify-between gap-2';

  const titleGroup = document.createElement('div');
  titleGroup.className = 'flex items-center gap-2 min-w-0';

  const heading = document.createElement('h1');
  heading.className = 'text-base font-semibold text-oc-text dark:text-oc-dark-text';
  heading.textContent = 'Interaction Blocked';
  titleGroup.appendChild(heading);

  if (verdict.targetKind === 'popup') {
    const popupPill = document.createElement('span');
    popupPill.className =
      'rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle';
    popupPill.textContent = 'pop-up';
    titleGroup.appendChild(popupPill);
  }
  topRow.appendChild(titleGroup);

  const latencyPill = document.createElement('span');
  latencyPill.className = 'shrink-0 text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted';
  latencyPill.textContent = `${verdict.totalLatencyMs.toFixed(0)} ms`;
  topRow.appendChild(latencyPill);
  headerBar.appendChild(topRow);

  const badgeRow = document.createElement('div');
  badgeRow.className = 'flex items-center gap-2 min-w-0';

  const dot = document.createElement('span');
  dot.className = 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-error dark:bg-oc-dark-error';
  badgeRow.appendChild(dot);

  const statusPill = document.createElement('span');
  statusPill.className =
    'text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error';
  statusPill.textContent = `scam-shield · blocked ${verdict.score}% — possible scam`;
  badgeRow.appendChild(statusPill);
  headerBar.appendChild(badgeRow);

  card.appendChild(headerBar);

  // Reasons box
  const reasonsBox = document.createElement('div');
  reasonsBox.className = 'bg-oc-errorBg dark:bg-oc-dark-errorBg px-4 py-3 space-y-1.5';
  const reasonsTitle = document.createElement('div');
  reasonsTitle.className =
    'text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error';
  reasonsTitle.textContent = 'Why this was blocked';
  reasonsBox.appendChild(reasonsTitle);

  const reasonsList = document.createElement('ul');
  reasonsList.className =
    'space-y-1 text-xs text-oc-text dark:text-oc-dark-text list-disc list-inside';
  for (const reason of verdict.topReasons.slice(0, 4)) {
    const li = document.createElement('li');
    li.textContent = reason;
    reasonsList.appendChild(li);
  }
  reasonsBox.appendChild(reasonsList);
  card.appendChild(reasonsBox);

  if (verdict.degraded && verdict.degradedReasons.length > 0) {
    const warnNote = document.createElement('div');
    warnNote.className =
      'bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-2 text-2xs text-oc-attention dark:text-oc-dark-attention';
    warnNote.textContent = verdict.degradedReasons[0] ?? 'Some offline models did not run.';
    card.appendChild(warnNote);
  }

  // Centered Show button + Close tab directly beneath
  const actionSection = document.createElement('div');
  actionSection.className = 'px-4 py-3.5 space-y-2.5';

  const actions = document.createElement('div');
  actions.className = 'flex flex-col gap-2';

  const showBtn = document.createElement('button');
  showBtn.type = 'button';
  showBtn.className =
    'w-full rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-2.5 text-xs font-semibold text-oc-attention dark:text-oc-dark-attention hover:bg-oc-element dark:hover:bg-oc-dark-element focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive cursor-pointer';
  showBtn.textContent = 'Show page anyway';
  showBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    callbacks.onShowAnyway();
  });
  actions.appendChild(showBtn);

  const closeTabBtn = document.createElement('button');
  closeTabBtn.type = 'button';
  closeTabBtn.className =
    'w-full rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-4 py-2.5 text-xs font-semibold text-oc-error dark:text-oc-dark-error hover:bg-oc-element dark:hover:bg-oc-dark-element focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive cursor-pointer';
  closeTabBtn.textContent = 'Close this tab';
  closeTabBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    callbacks.onCloseTab();
  });
  actions.appendChild(closeTabBtn);

  actionSection.appendChild(actions);

  const feedback = document.createElement('div');
  feedback.className = 'text-2xs text-oc-muted dark:text-oc-dark-muted min-h-4 text-center';

  const secondaryRow = document.createElement('div');
  secondaryRow.className =
    'flex flex-wrap items-center justify-center gap-4 text-2xs text-oc-muted dark:text-oc-dark-muted';

  if (window.history.length > 1) {
    const backBtn = document.createElement('button');
    backBtn.type = 'button';
    backBtn.className = 'underline hover:text-oc-text dark:hover:text-oc-dark-text cursor-pointer';
    backBtn.textContent = 'Go back';
    backBtn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      window.history.back();
    });
    secondaryRow.appendChild(backBtn);
  }

  if (verdict.hostname) {
    const hostName = verdict.hostname;
    const trustBtn = document.createElement('button');
    trustBtn.type = 'button';
    trustBtn.className = 'underline hover:text-oc-text dark:hover:text-oc-dark-text cursor-pointer';
    trustBtn.textContent = `Always trust ${hostName}`;
    trustBtn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      trustBtn.disabled = true;
      feedback.textContent = 'Saving to trusted list...';
      void callbacks
        .onTrustDomain(hostName)
        .then((res) => {
          if (!res.ok) {
            trustBtn.disabled = false;
            feedback.className =
              'text-2xs text-oc-error dark:text-oc-dark-error text-center';
            feedback.textContent = res.error ?? 'Could not add site to trusted list.';
          }
        })
        .catch((err: unknown) => {
          trustBtn.disabled = false;
          feedback.className = 'text-2xs text-oc-error dark:text-oc-dark-error text-center';
          feedback.textContent = err instanceof Error ? err.message : String(err);
        });
    });
    secondaryRow.appendChild(trustBtn);
  }

  if (secondaryRow.childElementCount > 0) {
    actionSection.appendChild(secondaryRow);
  }
  actionSection.appendChild(feedback);
  card.appendChild(actionSection);

  backdrop.appendChild(card);
  container.appendChild(backdrop);

  return { host, themeRoot };
}

export interface ControlInspectionModalOptions {
  tone: 'error' | 'attention';
  pillText: string;
  verdict: ScanVerdict;
  primaryCloseLabel: string;
  proceedLabel: string;
  revealLabel?: string;
  onClose: () => void;
  onProceed: () => void;
  onReveal?: () => void;
  onTrustDomain?: (hostname: string) => Promise<{ ok: boolean; error?: string }>;
}

export function buildControlInspectionModalHost(
  options: ControlInspectionModalOptions,
): { host: HTMLDivElement; themeRoot: HTMLDivElement } {
  const { host, themeRoot, container } = createThemedShadowHost('div', {
    hostAttr: 'data-scam-shield-host',
    zIndexClass: 'z-overlay',
  });

  const isError = options.tone === 'error';

  const backdrop = document.createElement('div');
  backdrop.className =
    'fixed inset-0 z-overlay flex items-center justify-center bg-oc-bg/85 dark:bg-oc-dark-bg/85 backdrop-blur-sm p-6 overflow-y-auto';
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop && e.isTrusted) {
      e.preventDefault();
      e.stopImmediatePropagation();
      options.onClose();
    }
  });

  const card = document.createElement('div');
  card.className =
    'w-full max-w-md rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel shadow-2xl divide-y divide-oc-border dark:divide-oc-dark-border text-left';

  // Header
  const header = document.createElement('div');
  header.className = 'flex items-center justify-between gap-2 px-4 py-2.5';

  const titleRow = document.createElement('div');
  titleRow.className = 'flex items-center gap-2 min-w-0';

  const dot = document.createElement('span');
  dot.className = isError
    ? 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-error dark:bg-oc-dark-error'
    : 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-attention dark:bg-oc-dark-attention';

  const pill = document.createElement('span');
  pill.className = isError
    ? 'truncate text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error'
    : 'truncate text-2xs font-semibold uppercase tracking-wider text-oc-attention dark:text-oc-dark-attention';
  pill.textContent = options.pillText;
  titleRow.append(dot, pill);

  const rightGroup = document.createElement('div');
  rightGroup.className = 'flex items-center gap-2 shrink-0';

  const latency = document.createElement('span');
  latency.className = 'text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted';
  latency.textContent = `${options.verdict.totalLatencyMs.toFixed(0)} ms`;

  const closeX = document.createElement('button');
  closeX.type = 'button';
  closeX.ariaLabel = 'Close';
  closeX.className =
    'rounded-sm px-1 text-sm leading-none text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text cursor-pointer';
  closeX.textContent = '×';
  closeX.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onClose();
  });

  rightGroup.append(latency, closeX);
  header.append(titleRow, rightGroup);
  card.appendChild(header);

  // Reasons section
  const reasonsSection = document.createElement('div');
  reasonsSection.className = isError
    ? 'bg-oc-errorBg dark:bg-oc-dark-errorBg px-4 py-3 space-y-1.5'
    : 'bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-3 space-y-1.5';

  const reasonsHeader = document.createElement('div');
  reasonsHeader.className = isError
    ? 'text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error'
    : 'text-2xs font-semibold uppercase tracking-wider text-oc-attention dark:text-oc-dark-attention';
  reasonsHeader.textContent = isError ? 'Why this was blocked' : 'Why this got a warning';
  reasonsSection.appendChild(reasonsHeader);

  const reasonsList = document.createElement('ul');
  reasonsList.className =
    'space-y-1 text-xs text-oc-text dark:text-oc-dark-text list-disc list-inside';
  const reasonItems =
    options.verdict.topReasons.length > 0
      ? options.verdict.topReasons.slice(0, 4)
      : ['Suspicious pattern detected offline.'];
  for (const r of reasonItems) {
    const li = document.createElement('li');
    li.textContent = r;
    reasonsList.appendChild(li);
  }
  reasonsSection.appendChild(reasonsList);
  card.appendChild(reasonsSection);

  // Actions
  const btnRow = document.createElement('div');
  btnRow.className = 'flex flex-col gap-2 px-4 py-3';

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className =
    'w-full rounded-sm border border-oc-done dark:border-oc-dark-done bg-oc-doneBg dark:bg-oc-dark-doneBg px-3 py-2 text-xs font-semibold text-oc-done dark:text-oc-dark-done hover:bg-oc-element dark:hover:bg-oc-dark-element cursor-pointer';
  closeBtn.textContent = options.primaryCloseLabel;
  closeBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onClose();
  });
  btnRow.appendChild(closeBtn);

  const proceedBtn = document.createElement('button');
  proceedBtn.type = 'button';
  proceedBtn.className = isError
    ? 'w-full rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-3 py-2 text-xs font-semibold text-oc-attention dark:text-oc-dark-attention hover:bg-oc-element dark:hover:bg-oc-dark-element cursor-pointer'
    : 'w-full rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-3 py-2 text-xs font-semibold text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover cursor-pointer';
  proceedBtn.textContent = options.proceedLabel;
  proceedBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onProceed();
  });
  btnRow.appendChild(proceedBtn);

  const secondaryRow = document.createElement('div');
  secondaryRow.className =
    'flex flex-wrap items-center justify-center gap-4 pt-0.5 text-2xs text-oc-muted dark:text-oc-dark-muted';

  if (options.revealLabel && options.onReveal) {
    const onReveal = options.onReveal;
    const revealBtn = document.createElement('button');
    revealBtn.type = 'button';
    revealBtn.className =
      'underline hover:text-oc-text dark:hover:text-oc-dark-text cursor-pointer';
    revealBtn.textContent = options.revealLabel;
    revealBtn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      onReveal();
    });
    secondaryRow.appendChild(revealBtn);
  }

  const feedback = document.createElement('div');
  feedback.className = 'hidden text-2xs text-center';

  if (options.verdict.hostname && options.onTrustDomain) {
    const targetHost = options.verdict.hostname;
    const onTrust = options.onTrustDomain;
    const trustBtn = document.createElement('button');
    trustBtn.type = 'button';
    trustBtn.className =
      'underline hover:text-oc-text dark:hover:text-oc-dark-text cursor-pointer';
    trustBtn.textContent = `Always trust ${targetHost}`;
    trustBtn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      trustBtn.disabled = true;
      feedback.className = 'text-2xs text-oc-muted dark:text-oc-dark-muted text-center';
      feedback.textContent = `Saving ${targetHost}...`;
      void onTrust(targetHost)
        .then((res) => {
          if (res.ok) {
            options.onClose();
          } else {
            trustBtn.disabled = false;
            feedback.className = 'text-2xs text-oc-error dark:text-oc-dark-error text-center';
            feedback.textContent = res.error ?? 'Could not add domain to trusted list.';
          }
        })
        .catch((err: unknown) => {
          trustBtn.disabled = false;
          feedback.className = 'text-2xs text-oc-error dark:text-oc-dark-error text-center';
          feedback.textContent = err instanceof Error ? err.message : String(err);
        });
    });
    secondaryRow.appendChild(trustBtn);
  }

  if (secondaryRow.childElementCount > 0) {
    btnRow.appendChild(secondaryRow);
  }
  btnRow.appendChild(feedback);

  card.appendChild(btnRow);
  backdrop.appendChild(card);
  container.appendChild(backdrop);

  return { host, themeRoot };
}

export function buildReblockCornerHost(options: {
  title: string;
  label: string;
  onClick: () => void;
}): { host: HTMLDivElement; themeRoot: HTMLDivElement } {
  const { host, themeRoot, container } = createThemedShadowHost('div', {
    hostAttr: 'data-scam-shield-host',
    zIndexClass: 'z-overlay',
  });

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.title = options.title;
  btn.className =
    'fixed bottom-4 right-4 z-overlay flex items-center gap-2 rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-panel dark:bg-oc-dark-panel px-3 py-2 text-xs font-semibold text-oc-error dark:text-oc-dark-error shadow-lg hover:bg-oc-errorBg dark:hover:bg-oc-dark-errorBg focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive cursor-pointer';

  btn.appendChild(createShieldSvg());
  const text = document.createElement('span');
  text.textContent = options.label;
  btn.appendChild(text);

  btn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onClick();
  });

  container.appendChild(btn);
  return { host, themeRoot };
}

export function buildBlockedItemCoverHost(options: {
  verdict: ScanVerdict;
  labelPrefix: string;
  compact: boolean;
  onShow: () => void;
}): { host: HTMLDivElement; themeRoot: HTMLDivElement } {
  const { host, themeRoot, container } = createThemedShadowHost('div', {
    hostAttr: 'data-scam-shield-host',
    zIndexClass: 'z-itemOverlay',
    fullSize: true,
  });

  const cover = document.createElement('div');
  cover.className =
    'flex h-full w-full items-center justify-center rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-panel/95 dark:bg-oc-dark-panel/95 backdrop-blur-sm p-2 text-center shadow-lg overflow-hidden';

  const inner = document.createElement('div');
  inner.className = options.compact
    ? 'flex items-center justify-center gap-2 max-w-full'
    : 'flex flex-col items-center justify-center gap-1.5 max-w-sm';

  const titleRow = document.createElement('div');
  titleRow.className = 'flex items-center justify-center gap-1.5 max-w-full';
  const dot = document.createElement('span');
  dot.className = 'inline-block h-1.5 w-1.5 shrink-0 rounded-full bg-oc-error dark:bg-oc-dark-error';
  const summary = document.createElement('span');
  summary.className =
    'text-xs font-semibold text-oc-error dark:text-oc-dark-error truncate max-w-full';
  summary.textContent = options.compact
    ? `${options.labelPrefix} blocked (${options.verdict.score}%)`
    : `${options.labelPrefix} blocked · ${options.verdict.score}%`;
  titleRow.append(dot, summary);
  inner.appendChild(titleRow);

  if (!options.compact && options.verdict.topReasons[0]) {
    const reason = document.createElement('span');
    reason.className = 'text-2xs text-oc-subtle dark:text-oc-dark-subtle line-clamp-2';
    reason.textContent = options.verdict.topReasons[0];
    inner.appendChild(reason);
  }

  const unlockBtn = document.createElement('button');
  unlockBtn.type = 'button';
  unlockBtn.className =
    'shrink-0 rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-2.5 py-0.5 text-2xs font-semibold text-oc-attention dark:text-oc-dark-attention hover:bg-oc-element dark:hover:bg-oc-dark-element cursor-pointer';
  unlockBtn.textContent = 'Show';
  unlockBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onShow();
  });
  inner.appendChild(unlockBtn);

  cover.appendChild(inner);
  container.appendChild(cover);
  return { host, themeRoot };
}

export function buildBlockedControlCoverHost(options: {
  verdict: ScanVerdict;
  kindLabel: 'link' | 'button';
  tall: boolean;
  onInspect: () => void;
}): { host: HTMLDivElement; themeRoot: HTMLDivElement } {
  const { host, themeRoot, container } = createThemedShadowHost('div', {
    hostAttr: 'data-scam-shield-host',
    zIndexClass: 'z-itemOverlay',
    fullSize: true,
  });

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.title = `Blocked ${options.kindLabel} (${options.verdict.score}%): ${options.verdict.topReasons[0] ?? 'Likely scam'}. Click to inspect.`;
  btn.setAttribute(
    'aria-label',
    `Blocked ${options.kindLabel} (${options.verdict.score} percent) — click to inspect`,
  );
  btn.className = options.tall
    ? 'flex h-full w-full flex-col items-center justify-center gap-1 rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-1.5 text-center shadow-sm hover:bg-oc-panel dark:hover:bg-oc-dark-panel focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive cursor-pointer overflow-hidden'
    : 'flex h-full w-full items-center justify-center gap-1.5 rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2 py-0.5 text-center shadow-sm hover:bg-oc-panel dark:hover:bg-oc-dark-panel focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive cursor-pointer overflow-hidden';

  const topLine = document.createElement('span');
  topLine.className = 'flex items-center justify-center gap-1.5 min-w-0 max-w-full';

  const dot = document.createElement('span');
  dot.className = 'inline-block h-1.5 w-1.5 shrink-0 rounded-full bg-oc-error dark:bg-oc-dark-error';

  const label = document.createElement('span');
  label.className =
    'truncate text-2xs font-semibold text-oc-error dark:text-oc-dark-error whitespace-nowrap';
  label.textContent = `Blocked ${options.verdict.score}%`;

  topLine.append(dot, label);
  btn.appendChild(topLine);

  if (options.tall && options.verdict.topReasons[0]) {
    const reason = document.createElement('span');
    reason.className =
      'line-clamp-2 max-w-full text-2xs text-oc-subtle dark:text-oc-dark-subtle';
    reason.textContent = options.verdict.topReasons[0];
    btn.appendChild(reason);
  }

  btn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onInspect();
  });

  container.appendChild(btn);
  return { host, themeRoot };
}

export function buildWarningInlineButtonHost(options: {
  hostAttr: 'data-scam-shield-link-badge' | 'data-scam-shield-btn-badge';
  verdict: ScanVerdict;
  kindLabel: 'link' | 'button';
  onInspect: () => void;
}): { host: HTMLSpanElement; themeRoot: HTMLSpanElement } {
  const { host, themeRoot, container } = createThemedShadowHost('span', {
    hostAttr: options.hostAttr,
  });

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.title = `Warning (${options.verdict.score}%): ${options.verdict.topReasons[0] ?? 'Suspicious item'}. Click to see why.`;
  btn.setAttribute(
    'aria-label',
    `Warning on ${options.kindLabel} (${options.verdict.score} percent) — click to see why`,
  );
  btn.className =
    'ml-1.5 inline-flex items-center gap-1 rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-1.5 py-0.5 font-mono text-2xs font-semibold text-oc-attention dark:text-oc-dark-attention hover:bg-oc-element dark:hover:bg-oc-dark-element focus:outline-none focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive align-middle cursor-pointer';

  const dot = document.createElement('span');
  dot.className =
    'inline-block h-1.5 w-1.5 shrink-0 rounded-full bg-oc-attention dark:bg-oc-dark-attention';

  const text = document.createElement('span');
  text.textContent = `Warning ${options.verdict.score}%`;

  btn.append(dot, text);

  btn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    options.onInspect();
  });

  container.appendChild(btn);
  return { host, themeRoot };
}
