import type { ScanVerdict } from '@scam-shield/protocol';
import type { BrowserModelsStatus, BrowserScanOptions } from './browser-engine.js';
import type {
  DashboardSnapshot,
  OffscreenRequest,
  PopupStateResponse,
  RuntimeRequest,
  TabProtectionSnapshot,
} from './messages.js';
import { BROWSER_TEXT_MODEL_SPEC, BROWSER_VISION_MODEL_SPEC } from './model-specs.js';
import { DEFAULT_MODEL_META } from './model-storage.js';
import {
  createChromeLocalStorageAdapter,
  createExtensionStore,
  type ExtensionSettings,
} from './store.js';

const OFFSCREEN_DOCUMENT_PATH = 'offscreen.html';

const store = createExtensionStore(createChromeLocalStorageAdapter());
const tabStates = new Map<number, TabProtectionSnapshot>();
const lastCaptureAtByTab = new Map<number, number>();

let offscreenCreatingPromise: Promise<void> | null = null;
let offscreenReady = false;
const offscreenReadyWaiters = new Set<() => void>();

function markOffscreenReady(): void {
  offscreenReady = true;
  for (const resolve of offscreenReadyWaiters) {
    resolve();
  }
  offscreenReadyWaiters.clear();
}

function isReceivingEndMissingError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes('Receiving end does not exist') || msg.includes('Could not establish connection');
}
let lastModelsStatus: BrowserModelsStatus = {
  offlineOnlyEnforced: true,
  modelsDir: 'Not installed',
  source: { ...DEFAULT_MODEL_META },
  text: {
    id: BROWSER_TEXT_MODEL_SPEC.id,
    label: BROWSER_TEXT_MODEL_SPEC.label,
    repoId: BROWSER_TEXT_MODEL_SPEC.repoId,
    fileName: BROWSER_TEXT_MODEL_SPEC.primaryOnnxFile,
    expectedBytes: BROWSER_TEXT_MODEL_SPEC.totalExpectedBytes,
    downloadedBytes: 0,
    state: 'not_downloaded',
    error: null,
  },
  vision: {
    id: BROWSER_VISION_MODEL_SPEC.id,
    label: BROWSER_VISION_MODEL_SPEC.label,
    repoId: BROWSER_VISION_MODEL_SPEC.repoId,
    fileName: BROWSER_VISION_MODEL_SPEC.primaryOnnxFile,
    expectedBytes: BROWSER_VISION_MODEL_SPEC.totalExpectedBytes,
    downloadedBytes: 0,
    state: 'not_downloaded',
    error: null,
  },
};

function makePausedVerdict(
  targetKind: ScanVerdict['targetKind'],
  url: string,
  itemId: string | null,
): ScanVerdict {
  let hostname = '';
  try {
    hostname = new URL(url).hostname.toLowerCase();
  } catch {
    hostname = '';
  }
  return {
    id: crypto.randomUUID(),
    targetKind,
    itemId,
    url,
    hostname,
    score: 0,
    level: 'safe',
    action: 'allow',
    allowlisted: false,
    blocklisted: false,
    degraded: false,
    degradedReasons: [],
    signals: [],
    topReasons: ['Protection paused'],
    ruleScore: 0,
    textModel: { state: 'skipped_disabled', score: null, latencyMs: null, label: null, error: null },
    visionModel: {
      state: 'skipped_disabled',
      score: null,
      latencyMs: null,
      label: null,
      error: null,
    },
    totalLatencyMs: 0,
    scannedAt: new Date().toISOString(),
  };
}

function toScanOptions(settings: ExtensionSettings): BrowserScanOptions {
  return {
    thresholds: {
      blockThreshold: settings.blockThreshold,
      warnThreshold: settings.warnThreshold,
    },
    enableTextModel: settings.enableTextModel,
    enableVisionModel: settings.enableVisionModel,
    allowlist: settings.allowlist,
    blocklist: settings.blocklist,
  };
}

async function hasOffscreenDocument(): Promise<boolean> {
  const offscreenUrl = chrome.runtime.getURL(OFFSCREEN_DOCUMENT_PATH);
  if (typeof chrome.runtime.getContexts === 'function') {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT' as chrome.runtime.ContextType],
      documentUrls: [offscreenUrl],
    });
    return contexts.length > 0;
  }
  return false;
}

function sendRawToOffscreen<T extends { ok: boolean; error?: string }>(
  request: OffscreenRequest,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    chrome.runtime.sendMessage(request, (response: T | undefined) => {
      const err = chrome.runtime.lastError;
      if (err) {
        reject(new Error(err.message));
        return;
      }
      if (!response) {
        reject(new Error('No response from Scam Shield offline engine.'));
        return;
      }
      resolve(response);
    });
  });
}

async function waitForOffscreenReady(timeoutMs = 8000): Promise<void> {
  if (offscreenReady) return;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (offscreenReady) return;
    try {
      const res = await sendRawToOffscreen<{ ok: boolean }>({
        target: 'offscreen',
        type: 'OFFSCREEN_PING',
      });
      if (res.ok) {
        markOffscreenReady();
        return;
      }
    } catch (err) {
      if (!isReceivingEndMissingError(err)) {
        throw err;
      }
    }

    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        offscreenReadyWaiters.delete(onReady);
        resolve();
      }, 60);
      const onReady = () => {
        clearTimeout(timer);
        resolve();
      };
      offscreenReadyWaiters.add(onReady);
    });
  }

  throw new Error('Scam Shield offline engine offscreen document did not become ready in time.');
}

async function ensureOffscreenDocument(): Promise<void> {
  const exists = await hasOffscreenDocument();
  if (!exists) {
    offscreenReady = false;
    if (!offscreenCreatingPromise) {
      offscreenCreatingPromise = (async () => {
        try {
          await chrome.offscreen.createDocument({
            url: OFFSCREEN_DOCUMENT_PATH,
            reasons: ['WORKERS'],
            justification:
              'Run offline ONNX phishing and visual scam models in WebAssembly inside the extension.',
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!msg.includes('Only a single offscreen document')) {
            throw err;
          }
        } finally {
          offscreenCreatingPromise = null;
        }
      })();
    }
    await offscreenCreatingPromise;
  }

  await waitForOffscreenReady();
}

async function callOffscreen<T extends { ok: boolean; error?: string }>(
  request: OffscreenRequest,
): Promise<T> {
  await ensureOffscreenDocument();
  let res: T;
  try {
    res = await sendRawToOffscreen<T>(request);
  } catch (err) {
    if (!isReceivingEndMissingError(err)) {
      throw err;
    }
    // Offscreen document may have been reclaimed by Chrome while idle — recreate once.
    offscreenReady = false;
    await ensureOffscreenDocument();
    res = await sendRawToOffscreen<T>(request);
  }

  if (!res.ok) {
    throw new Error(res.error ?? 'Offline engine error.');
  }
  return res;
}

async function refreshModelsStatus(): Promise<BrowserModelsStatus> {
  const res = await callOffscreen<{ ok: true; models: BrowserModelsStatus }>({
    target: 'offscreen',
    type: 'OFFSCREEN_GET_MODELS',
  });
  lastModelsStatus = res.models;
  return lastModelsStatus;
}

async function buildDashboardSnapshot(): Promise<DashboardSnapshot> {
  const [data, models] = await Promise.all([store.getData(), refreshModelsStatus()]);
  return {
    settings: data.settings,
    models,
    stats: data.stats,
    history: data.history,
  };
}

async function pushDashboardUpdate(): Promise<void> {
  try {
    const data = await store.getData();
    const snapshot: DashboardSnapshot = {
      settings: data.settings,
      models: lastModelsStatus,
      stats: data.stats,
      history: data.history,
    };
    chrome.runtime.sendMessage({ type: 'DASHBOARD_SNAPSHOT_PUSH', snapshot }, () => {
      void chrome.runtime.lastError;
    });
  } catch {
    // Ignore when no dashboard tab is open.
  }
}

function ensureTabState(tabId: number, url: string): TabProtectionSnapshot {
  let hostname = '';
  try {
    hostname = new URL(url).hostname.toLowerCase();
  } catch {
    hostname = '';
  }
  const existing = tabStates.get(tabId);
  if (existing && existing.url === url) {
    return existing;
  }
  const fresh: TabProtectionSnapshot = {
    tabId,
    url,
    hostname,
    pageVerdict: null,
    blockedItemsCount: 0,
    warnedItemsCount: 0,
    unlockedUrl: existing?.unlockedUrl === url ? existing.unlockedUrl : null,
  };
  tabStates.set(tabId, fresh);
  return fresh;
}

async function updateTabBadge(tabId: number, settings?: ExtensionSettings): Promise<void> {
  const effectiveSettings = settings ?? (await store.getData()).settings;
  if (!effectiveSettings.protectionEnabled) {
    await chrome.action.setBadgeText({ tabId, text: 'OFF' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#737373' });
    return;
  }

  const state = tabStates.get(tabId);
  const pv = state?.pageVerdict ?? null;

  if (pv && pv.action === 'block_tab') {
    await chrome.action.setBadgeText({ tabId, text: `${pv.score}` });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#f14c4c' });
    return;
  }

  if (state && state.blockedItemsCount > 0) {
    await chrome.action.setBadgeText({
      tabId,
      text: `${Math.min(99, state.blockedItemsCount)}`,
    });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#cca700' });
    return;
  }

  const modelsReady =
    (!effectiveSettings.enableTextModel || lastModelsStatus.text.state === 'ready') &&
    (!effectiveSettings.enableVisionModel || lastModelsStatus.vision.state === 'ready');

  if (!modelsReady || (pv && pv.degraded)) {
    await chrome.action.setBadgeText({ tabId, text: '!' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#cca700' });
    return;
  }

  await chrome.action.setBadgeText({ tabId, text: 'OK' });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: '#286983' });
}

async function tryCaptureTabScreenshot(tab: chrome.tabs.Tab): Promise<string | null> {
  if (!tab.id || !tab.active || tab.windowId === undefined) return null;
  const now = Date.now();
  const prev = lastCaptureAtByTab.get(tab.id) ?? 0;
  if (now - prev < 2500) return null;

  try {
    const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, {
      format: 'jpeg',
      quality: 65,
    });
    if (dataUrl.startsWith('data:image/jpeg;base64,')) {
      lastCaptureAtByTab.set(tab.id, now);
      return dataUrl;
    }
    return null;
  } catch {
    return null;
  }
}

async function openDashboardTab(
  tab?: 'overview' | 'scanner' | 'activity' | 'models' | 'rules',
  setup = false,
): Promise<void> {
  const base = chrome.runtime.getURL('dashboard.html');
  const params = new URLSearchParams();
  if (tab) params.set('tab', tab);
  if (setup) params.set('setup', '1');
  const targetUrl = params.toString() ? `${base}?${params.toString()}` : base;

  const existing = await chrome.tabs.query({ url: `${base}*` });
  if (existing.length > 0 && existing[0]?.id !== undefined) {
    await chrome.tabs.update(existing[0].id, { url: targetUrl, active: true });
    if (existing[0].windowId !== undefined) {
      await chrome.windows.update(existing[0].windowId, { focused: true }).catch(() => undefined);
    }
    return;
  }

  await chrome.tabs.create({ url: targetUrl });
}

async function handleMessage(
  msg: RuntimeRequest,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  if (msg.type === 'OFFSCREEN_READY') {
    markOffscreenReady();
    return { ok: true };
  }

  if (msg.type === 'MODELS_STATUS_PUSH') {
    markOffscreenReady();
    lastModelsStatus = msg.models;
    void pushDashboardUpdate();
    return { ok: true };
  }

  const data = await store.getData();
  const { settings } = data;
  const scanOptions = toScanOptions(settings);

  switch (msg.type) {
    case 'SCAN_PAGE': {
      const tab = sender.tab;
      const tabId = tab?.id;
      const payload = { ...msg.payload };

      if (!settings.protectionEnabled) {
        const paused = makePausedVerdict(
          payload.behavior.isPopupWindow ? 'popup' : 'page',
          payload.url,
          null,
        );
        if (tabId !== undefined) {
          const ts = ensureTabState(tabId, payload.url);
          ts.pageVerdict = paused;
          await updateTabBadge(tabId, settings);
        }
        return { ok: true, verdict: paused, alreadyUnlocked: false };
      }

      const visionReady = settings.enableVisionModel && lastModelsStatus.vision.state === 'ready';
      if (payload.includeVision && visionReady && tab && !payload.screenshotDataUrl) {
        payload.screenshotDataUrl = await tryCaptureTabScreenshot(tab);
      }

      const res = await callOffscreen<{ ok: true; verdict: ScanVerdict }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_PAGE',
        payload,
        options: scanOptions,
      });

      await store.recordVerdict(res.verdict, true);
      void pushDashboardUpdate();

      let alreadyUnlocked = false;
      if (tabId !== undefined) {
        const ts = ensureTabState(tabId, payload.url);
        ts.pageVerdict = res.verdict;
        alreadyUnlocked = ts.unlockedUrl === payload.url;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true, verdict: res.verdict, alreadyUnlocked };
    }

    case 'SCAN_LINKS': {
      const tabId = sender.tab?.id;
      if (!settings.protectionEnabled) {
        return {
          ok: true,
          verdicts: msg.payload.links.map((item) =>
            makePausedVerdict('link', item.link.href, item.link.id),
          ),
        };
      }

      const res = await callOffscreen<{ ok: true; verdicts: ScanVerdict[] }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_LINKS',
        payload: msg.payload,
        options: scanOptions,
      });

      for (const verdict of res.verdicts) {
        await store.recordVerdict(verdict, verdict.level !== 'safe');
      }
      if (res.verdicts.some((v) => v.level !== 'safe')) {
        void pushDashboardUpdate();
      }

      if (tabId !== undefined) {
        const firstPageUrl = msg.payload.links[0]?.pageUrl ?? sender.tab?.url ?? '';
        const ts = ensureTabState(tabId, firstPageUrl);
        ts.blockedItemsCount += res.verdicts.filter((v) => v.action === 'block_item').length;
        ts.warnedItemsCount += res.verdicts.filter((v) => v.action === 'warn_item').length;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true, verdicts: res.verdicts };
    }

    case 'SCAN_BUTTONS': {
      const tabId = sender.tab?.id;
      if (!settings.protectionEnabled) {
        return {
          ok: true,
          verdicts: msg.payload.buttons.map((item) =>
            makePausedVerdict('button', item.button.targetUrl ?? item.pageUrl, item.button.id),
          ),
        };
      }

      const res = await callOffscreen<{ ok: true; verdicts: ScanVerdict[] }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_BUTTONS',
        payload: msg.payload,
        options: scanOptions,
      });

      for (const verdict of res.verdicts) {
        await store.recordVerdict(verdict, verdict.level !== 'safe');
      }
      if (res.verdicts.some((v) => v.level !== 'safe')) {
        void pushDashboardUpdate();
      }

      if (tabId !== undefined) {
        const firstPageUrl = msg.payload.buttons[0]?.pageUrl ?? sender.tab?.url ?? '';
        const ts = ensureTabState(tabId, firstPageUrl);
        ts.blockedItemsCount += res.verdicts.filter((v) => v.action === 'block_item').length;
        ts.warnedItemsCount += res.verdicts.filter((v) => v.action === 'warn_item').length;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true, verdicts: res.verdicts };
    }

    case 'SCAN_EMAIL': {
      const tabId = sender.tab?.id;
      if (!settings.protectionEnabled) {
        return {
          ok: true,
          verdict: makePausedVerdict('email', msg.payload.pageUrl, msg.payload.itemId),
        };
      }

      const res = await callOffscreen<{ ok: true; verdict: ScanVerdict }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_EMAIL',
        payload: msg.payload,
        options: scanOptions,
      });

      await store.recordVerdict(res.verdict, true);
      void pushDashboardUpdate();

      if (tabId !== undefined) {
        const ts = ensureTabState(tabId, msg.payload.pageUrl);
        if (res.verdict.action === 'block_item') ts.blockedItemsCount += 1;
        if (res.verdict.action === 'warn_item') ts.warnedItemsCount += 1;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true, verdict: res.verdict };
    }

    case 'SCAN_AD': {
      const tabId = sender.tab?.id;
      if (!settings.protectionEnabled) {
        return {
          ok: true,
          verdict: makePausedVerdict(
            msg.payload.targetKind,
            msg.payload.destinationUrl ?? msg.payload.pageUrl,
            msg.payload.itemId,
          ),
        };
      }

      const res = await callOffscreen<{ ok: true; verdict: ScanVerdict }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_AD',
        payload: msg.payload,
        options: scanOptions,
      });

      await store.recordVerdict(res.verdict, res.verdict.level !== 'safe');
      if (res.verdict.level !== 'safe') {
        void pushDashboardUpdate();
      }

      if (tabId !== undefined) {
        const ts = ensureTabState(tabId, msg.payload.pageUrl);
        if (res.verdict.action === 'block_item') ts.blockedItemsCount += 1;
        if (res.verdict.action === 'warn_item') ts.warnedItemsCount += 1;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true, verdict: res.verdict };
    }

    case 'TEST_SCAN_PAGE': {
      const res = await callOffscreen<{ ok: true; verdict: ScanVerdict }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_PAGE',
        payload: msg.payload,
        options: scanOptions,
      });
      await store.recordVerdict(res.verdict, true);
      void pushDashboardUpdate();
      return { ok: true, verdict: res.verdict };
    }

    case 'TEST_SCAN_EMAIL': {
      const res = await callOffscreen<{ ok: true; verdict: ScanVerdict }>({
        target: 'offscreen',
        type: 'OFFSCREEN_SCAN_EMAIL',
        payload: msg.payload,
        options: scanOptions,
      });
      await store.recordVerdict(res.verdict, true);
      void pushDashboardUpdate();
      return { ok: true, verdict: res.verdict };
    }

    case 'TAB_UNLOCKED': {
      const tabId = sender.tab?.id;
      if (tabId !== undefined) {
        const ts = ensureTabState(tabId, msg.url);
        ts.unlockedUrl = msg.url;
        await updateTabBadge(tabId, settings);
      }
      return { ok: true };
    }

    case 'TAB_RELOCKED': {
      const tabId = sender.tab?.id;
      if (tabId !== undefined) {
        const ts = tabStates.get(tabId);
        if (ts) {
          ts.unlockedUrl = null;
          await updateTabBadge(tabId, settings);
        }
      }
      return { ok: true };
    }

    case 'CLOSE_CURRENT_TAB': {
      if (sender.tab?.id !== undefined) {
        await chrome.tabs.remove(sender.tab.id);
      }
      return { ok: true };
    }

    case 'TRUST_DOMAIN': {
      await store.addAllowlist(msg.domain);
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'UNTRUST_DOMAIN': {
      await store.removeAllowlist(msg.domain);
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'BLOCK_DOMAIN': {
      await store.addBlocklist(msg.domain);
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'UNBLOCK_DOMAIN': {
      await store.removeBlocklist(msg.domain);
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'UPDATE_SETTINGS': {
      await store.updateSettings(msg.patch);
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'CLEAR_HISTORY': {
      await store.clearHistory();
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'DOWNLOAD_MODELS': {
      const res = await callOffscreen<{ ok: true; models: BrowserModelsStatus }>({
        target: 'offscreen',
        type: 'OFFSCREEN_DOWNLOAD_MODELS',
      });
      lastModelsStatus = res.models;
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'CANCEL_MODEL_DOWNLOAD': {
      const res = await callOffscreen<{ ok: true; models: BrowserModelsStatus }>({
        target: 'offscreen',
        type: 'OFFSCREEN_CANCEL_DOWNLOAD',
      });
      lastModelsStatus = res.models;
      void pushDashboardUpdate();
      return { ok: true };
    }

    case 'RELOAD_MODELS': {
      const res = await callOffscreen<{ ok: true; models: BrowserModelsStatus }>({
        target: 'offscreen',
        type: 'OFFSCREEN_RELOAD_MODELS',
      });
      lastModelsStatus = res.models;
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'DELETE_MODELS': {
      const res = await callOffscreen<{ ok: true; models: BrowserModelsStatus }>({
        target: 'offscreen',
        type: 'OFFSCREEN_DELETE_MODELS',
      });
      lastModelsStatus = res.models;
      const snapshot = await buildDashboardSnapshot();
      void pushDashboardUpdate();
      return { ok: true, snapshot };
    }

    case 'RESCAN_TAB': {
      const existing = tabStates.get(msg.tabId);
      if (existing) {
        existing.blockedItemsCount = 0;
        existing.warnedItemsCount = 0;
        existing.unlockedUrl = null;
      }
      try {
        await chrome.tabs.sendMessage(msg.tabId, { type: 'FORCE_RESCAN' });
        return { ok: true };
      } catch (err) {
        if (!isReceivingEndMissingError(err)) {
          throw err;
        }
        const tab = await chrome.tabs.get(msg.tabId);
        const url = tab.url ?? '';
        if (!/^https?:\/\//i.test(url)) {
          throw new Error('Cannot scan browser system pages.');
        }
        await chrome.scripting.executeScript({
          target: { tabId: msg.tabId },
          files: ['content.js'],
        });
        return { ok: true };
      }
    }

    case 'OPEN_DASHBOARD': {
      await openDashboardTab(msg.tab);
      return { ok: true };
    }

    case 'GET_DASHBOARD_SNAPSHOT': {
      const snapshot = await buildDashboardSnapshot();
      return { ok: true, snapshot };
    }

    case 'GET_POPUP_STATE': {
      const models = await refreshModelsStatus().catch(() => lastModelsStatus);
      const tab = tabStates.get(msg.tabId) ?? null;
      const response: PopupStateResponse = {
        ok: true,
        settings,
        models,
        tab,
      };
      return response;
    }
  }
}

chrome.runtime.onMessage.addListener((raw: unknown, sender, sendResponse) => {
  if (
    typeof raw !== 'object' ||
    raw === null ||
    ('target' in raw && (raw as { target?: unknown }).target === 'offscreen')
  ) {
    return false;
  }

  const msgType = 'type' in raw ? (raw as { type?: unknown }).type : null;
  if (typeof msgType !== 'string' || msgType === 'DASHBOARD_SNAPSHOT_PUSH') {
    return false;
  }

  const msg = raw as RuntimeRequest;

  void handleMessage(msg, sender)
    .then((result) => sendResponse(result))
    .catch((err: unknown) => {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    });
  return true;
});

chrome.runtime.onInstalled.addListener((details) => {
  void refreshModelsStatus()
    .then((models) => {
      const missing = models.text.state !== 'ready' || models.vision.state !== 'ready';
      if (details.reason === 'install' && missing) {
        return openDashboardTab('models', true);
      }
      return undefined;
    })
    .catch(() => {
      if (details.reason === 'install') {
        void openDashboardTab('models', true);
      }
    });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  lastCaptureAtByTab.delete(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    const prev = tabStates.get(tabId);
    if (prev && prev.url !== changeInfo.url) {
      tabStates.delete(tabId);
    }
  }
});

// Warm up offscreen engine on startup.
void refreshModelsStatus().catch(() => undefined);
