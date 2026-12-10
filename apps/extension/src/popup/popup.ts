import type { ModelLoadState } from '@scam-shield/protocol';
import type { PopupStateResponse } from '../messages.js';

const THEME_STORAGE_KEY = 'scamShieldTheme';
type ThemeMode = 'dark' | 'light';

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing popup element #${id}`);
  return el as T;
}

const statusDot = getEl<HTMLSpanElement>('status-dot');
const btnDashboard = getEl<HTMLButtonElement>('btn-dashboard');
const btnTheme = getEl<HTMLButtonElement>('btn-theme');
const modelsBanner = getEl<HTMLDivElement>('models-banner');
const modelsBannerText = getEl<HTMLSpanElement>('models-banner-text');
const btnSetupModels = getEl<HTMLButtonElement>('btn-setup-models');
const tabDot = getEl<HTMLSpanElement>('tab-dot');
const tabHost = getEl<HTMLDivElement>('tab-host');
const tabScore = getEl<HTMLDivElement>('tab-score');
const tabVerdict = getEl<HTMLDivElement>('tab-verdict');
const tabItemsSummary = getEl<HTMLDivElement>('tab-items-summary');
const tabReasons = getEl<HTMLUListElement>('tab-reasons');
const thresholdLabel = getEl<HTMLSpanElement>('threshold-label');
const btnToggleShield = getEl<HTMLButtonElement>('btn-toggle-shield');
const textModelState = getEl<HTMLDivElement>('text-model-state');
const visionModelState = getEl<HTMLDivElement>('vision-model-state');
const btnRescan = getEl<HTMLButtonElement>('btn-rescan');
const btnTrust = getEl<HTMLButtonElement>('btn-trust');
const btnBlock = getEl<HTMLButtonElement>('btn-block');
const actionFeedback = getEl<HTMLDivElement>('action-feedback');

let activeTabId: number | null = null;
let activeHostname = '';
let currentTheme: ThemeMode = 'dark';
let protectionEnabled = true;

function applyTheme(theme: ThemeMode): void {
  currentTheme = theme;
  const root = document.documentElement;
  if (theme === 'dark') root.classList.add('dark');
  else root.classList.remove('dark');
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', theme);
  btnTheme.textContent = theme === 'dark' ? 'Light' : 'Dark';
}

function loadTheme(): void {
  chrome.storage.local.get([THEME_STORAGE_KEY], (items) => {
    const saved = items[THEME_STORAGE_KEY];
    applyTheme(saved === 'light' ? 'light' : 'dark');
  });
}

btnTheme.addEventListener('click', () => {
  const next: ThemeMode = currentTheme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  chrome.storage.local.set({ [THEME_STORAGE_KEY]: next });
});

function showFeedback(text: string, isError: boolean): void {
  actionFeedback.textContent = text;
  actionFeedback.className = isError
    ? 'rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-1.5 text-2xs text-oc-error dark:text-oc-dark-error'
    : 'rounded-sm border border-oc-done dark:border-oc-dark-done bg-oc-doneBg dark:bg-oc-dark-doneBg px-2.5 py-1.5 text-2xs text-oc-done dark:text-oc-dark-done';
}

function sendMsgOnce<T>(payload: unknown): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(payload, (response: T) => {
      const err = chrome.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve(response);
    });
  });
}

async function sendMsg<T>(payload: unknown): Promise<T> {
  try {
    return await sendMsgOnce<T>(payload);
  } catch (err) {
    const text = err instanceof Error ? err.message : String(err);
    if (!text.includes('Receiving end does not exist')) {
      throw err;
    }
    await new Promise((r) => setTimeout(r, 150));
    return sendMsgOnce<T>(payload);
  }
}

function formatModelBadge(el: HTMLElement, state: ModelLoadState, enabled: boolean): void {
  if (!enabled) {
    el.textContent = 'off';
    el.className = 'mt-0.5 font-medium text-oc-muted dark:text-oc-dark-muted';
    return;
  }
  if (state === 'ready') {
    el.textContent = 'ready';
    el.className = 'mt-0.5 font-medium text-oc-done dark:text-oc-dark-done';
    return;
  }
  if (state === 'downloading') {
    el.textContent = 'downloading';
    el.className = 'mt-0.5 font-medium text-oc-running dark:text-oc-dark-running';
    return;
  }
  if (state === 'loading') {
    el.textContent = 'loading';
    el.className = 'mt-0.5 font-medium text-oc-running dark:text-oc-dark-running';
    return;
  }
  if (state === 'error') {
    el.textContent = 'error';
    el.className = 'mt-0.5 font-medium text-oc-error dark:text-oc-dark-error';
    return;
  }
  el.textContent = 'not installed';
  el.className = 'mt-0.5 font-medium text-oc-attention dark:text-oc-dark-attention';
}

function render(state: PopupStateResponse, fallbackUrl: string): void {
  const { settings, models, tab } = state;
  protectionEnabled = settings.protectionEnabled;

  const readyCount =
    (models.text.state === 'ready' ? 1 : 0) + (models.vision.state === 'ready' ? 1 : 0);
  const anyDownloading =
    models.text.state === 'downloading' || models.vision.state === 'downloading';

  if (!settings.protectionEnabled) {
    statusDot.className =
      'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-idle dark:bg-oc-dark-idle';
    btnToggleShield.textContent = 'Paused';
    btnToggleShield.className =
      'rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-2 py-0.5 text-2xs text-oc-attention dark:text-oc-dark-attention cursor-pointer';
  } else {
    statusDot.className =
      readyCount === 2
        ? 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-done dark:bg-oc-dark-done'
        : anyDownloading
          ? 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-running dark:bg-oc-dark-running animate-pulse-dot'
          : 'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-attention dark:bg-oc-dark-attention';
    btnToggleShield.textContent = 'Active';
    btnToggleShield.className =
      'rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2 py-0.5 text-2xs text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive cursor-pointer';
  }

  if (readyCount < 2) {
    modelsBannerText.textContent = anyDownloading
      ? 'Downloading offline AI models...'
      : `Offline AI models missing (${readyCount}/2)`;
    modelsBanner.className =
      'flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-3.5 py-2 text-2xs text-oc-attention dark:text-oc-dark-attention';
  } else {
    modelsBanner.className = 'hidden';
  }

  thresholdLabel.textContent = `>= ${settings.blockThreshold}%`;
  formatModelBadge(textModelState, models.text.state, settings.enableTextModel);
  formatModelBadge(visionModelState, models.vision.state, settings.enableVisionModel);

  let host = tab?.hostname ?? '';
  if (!host && fallbackUrl) {
    try {
      host = new URL(fallbackUrl).hostname.toLowerCase();
    } catch {
      host = '';
    }
  }
  activeHostname = host;
  tabHost.textContent = host || 'browser page';
  btnTrust.disabled = !host;
  btnBlock.disabled = !host;

  const verdict = tab?.pageVerdict ?? null;
  tabReasons.replaceChildren();
  if (!verdict) {
    tabDot.className =
      'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-idle dark:bg-oc-dark-idle';
    tabScore.textContent = '—';
    tabScore.className =
      'text-sm font-semibold tabular-nums text-oc-muted dark:text-oc-dark-muted';
    tabVerdict.textContent = host ? 'not scanned' : 'not scannable';
    tabVerdict.className =
      'text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted';
    tabItemsSummary.textContent = '';
    tabReasons.className = 'hidden';
    return;
  }

  tabScore.textContent = `${verdict.score}%`;
  if (verdict.level === 'scam') {
    tabDot.className =
      'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-error dark:bg-oc-dark-error';
    tabScore.className =
      'text-sm font-semibold tabular-nums text-oc-error dark:text-oc-dark-error';
    tabVerdict.textContent = tab?.unlockedUrl === tab?.url ? 'shown' : 'blocked';
    tabVerdict.className =
      'text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error';
  } else if (verdict.level === 'suspicious') {
    tabDot.className =
      'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-attention dark:bg-oc-dark-attention';
    tabScore.className =
      'text-sm font-semibold tabular-nums text-oc-attention dark:text-oc-dark-attention';
    tabVerdict.textContent = 'caution';
    tabVerdict.className =
      'text-2xs font-semibold uppercase tracking-wider text-oc-attention dark:text-oc-dark-attention';
  } else {
    tabDot.className =
      'inline-block h-2 w-2 shrink-0 rounded-full bg-oc-done dark:bg-oc-dark-done';
    tabScore.className =
      'text-sm font-semibold tabular-nums text-oc-done dark:text-oc-dark-done';
    tabVerdict.textContent = verdict.allowlisted ? 'trusted' : 'safe';
    tabVerdict.className =
      'text-2xs font-semibold uppercase tracking-wider text-oc-done dark:text-oc-dark-done';
  }

  const parts: string[] = [];
  if (tab && tab.blockedItemsCount > 0) {
    parts.push(`${tab.blockedItemsCount} blocked`);
  }
  if (tab && tab.warnedItemsCount > 0) {
    parts.push(`${tab.warnedItemsCount} warning${tab.warnedItemsCount === 1 ? '' : 's'}`);
  }
  if (verdict.degraded) {
    parts.push('rules only');
  }
  tabItemsSummary.textContent = parts.join(' · ');

  const reasons = verdict.topReasons.slice(0, 3);
  if (reasons.length > 0) {
    tabReasons.className =
      verdict.level === 'scam'
        ? 'rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-2 space-y-1 text-2xs text-oc-text dark:text-oc-dark-text list-disc list-inside'
        : verdict.level === 'suspicious'
          ? 'rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-2.5 py-2 space-y-1 text-2xs text-oc-text dark:text-oc-dark-text list-disc list-inside'
          : 'rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-2 space-y-1 text-2xs text-oc-subtle dark:text-oc-dark-subtle list-disc list-inside';
    for (const reason of reasons) {
      const li = document.createElement('li');
      li.textContent = reason;
      tabReasons.appendChild(li);
    }
  } else {
    tabReasons.className = 'hidden';
  }
}

async function loadState(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTabId = tab?.id ?? null;
  if (activeTabId === null) return;
  const response = await sendMsg<PopupStateResponse>({
    type: 'GET_POPUP_STATE',
    tabId: activeTabId,
  });
  if (response.ok) {
    render(response, tab?.url ?? '');
  }
}

btnDashboard.addEventListener('click', () => {
  void sendMsg({ type: 'OPEN_DASHBOARD', tab: 'overview' }).then(() => window.close());
});

btnSetupModels.addEventListener('click', () => {
  void sendMsg({ type: 'OPEN_DASHBOARD', tab: 'models' }).then(() => window.close());
});

btnToggleShield.addEventListener('click', () => {
  void sendMsg<{ ok: boolean; error?: string }>({
    type: 'UPDATE_SETTINGS',
    patch: { protectionEnabled: !protectionEnabled },
  })
    .then(async (res) => {
      if (!res.ok) {
        showFeedback(res.error ?? 'Failed to update protection.', true);
        return;
      }
      await loadState();
    })
    .catch((err: unknown) => {
      showFeedback(err instanceof Error ? err.message : String(err), true);
    });
});

btnRescan.addEventListener('click', () => {
  if (activeTabId === null) return;
  void sendMsg<{ ok: boolean; error?: string }>({ type: 'RESCAN_TAB', tabId: activeTabId })
    .then(async (res) => {
      if (!res.ok) {
        showFeedback(res.error ?? 'Could not scan this tab.', true);
        return;
      }
      showFeedback('Re-scanned active tab.', false);
      setTimeout(() => void loadState(), 350);
    })
    .catch((err: unknown) => {
      showFeedback(err instanceof Error ? err.message : String(err), true);
    });
});

btnTrust.addEventListener('click', () => {
  if (!activeHostname) return;
  void sendMsg<{ ok: boolean; error?: string }>({ type: 'TRUST_DOMAIN', domain: activeHostname })
    .then(async (res) => {
      if (!res.ok) {
        showFeedback(res.error ?? 'Failed to trust domain.', true);
        return;
      }
      showFeedback(`Trusted ${activeHostname}.`, false);
      if (activeTabId !== null) {
        await sendMsg({ type: 'RESCAN_TAB', tabId: activeTabId }).catch(() => undefined);
      }
      await loadState();
    })
    .catch((err: unknown) => {
      showFeedback(err instanceof Error ? err.message : String(err), true);
    });
});

btnBlock.addEventListener('click', () => {
  if (!activeHostname) return;
  void sendMsg<{ ok: boolean; error?: string }>({ type: 'BLOCK_DOMAIN', domain: activeHostname })
    .then(async (res) => {
      if (!res.ok) {
        showFeedback(res.error ?? 'Failed to block domain.', true);
        return;
      }
      showFeedback(`Blocked ${activeHostname}.`, false);
      if (activeTabId !== null) {
        await sendMsg({ type: 'RESCAN_TAB', tabId: activeTabId }).catch(() => undefined);
      }
      await loadState();
    })
    .catch((err: unknown) => {
      showFeedback(err instanceof Error ? err.message : String(err), true);
    });
});

loadTheme();
void loadState().catch((err: unknown) => {
  showFeedback(err instanceof Error ? err.message : String(err), true);
});
