import {
  BrowserScanEngine,
  type BrowserModelsStatus,
  type BrowserScanOptions,
} from '../browser-engine.js';
import type { OffscreenRequest } from '../messages.js';

const engine = new BrowserScanEngine();
let initPromise: Promise<BrowserModelsStatus> | null = null;

function broadcastModelsStatus(status: BrowserModelsStatus): void {
  try {
    chrome.runtime.sendMessage({ type: 'MODELS_STATUS_PUSH', models: status }, () => {
      // Ignore "Receiving end does not exist" when dashboard/popup is closed.
      void chrome.runtime.lastError;
    });
  } catch {
    // Ignore when extension is shutting down.
  }
}

engine.onStatusChange((status) => {
  broadcastModelsStatus(status);
});

function ensureInitialized(): Promise<BrowserModelsStatus> {
  if (!initPromise) {
    initPromise = engine.initFromStorage();
  }
  return initPromise;
}

async function handleOffscreenRequest(msg: OffscreenRequest): Promise<unknown> {
  switch (msg.type) {
    case 'OFFSCREEN_PING':
      return { ok: true };

    case 'OFFSCREEN_GET_MODELS': {
      await ensureInitialized();
      return { ok: true, models: engine.getModelsStatus() };
    }

    case 'OFFSCREEN_DOWNLOAD_MODELS': {
      const models = await engine.downloadAndLoadModels();
      return { ok: true, models };
    }

    case 'OFFSCREEN_CANCEL_DOWNLOAD': {
      engine.cancelDownload();
      return { ok: true, models: engine.getModelsStatus() };
    }

    case 'OFFSCREEN_RELOAD_MODELS': {
      initPromise = engine.reloadModels();
      const models = await initPromise;
      return { ok: true, models };
    }

    case 'OFFSCREEN_DELETE_MODELS': {
      initPromise = engine.deleteStoredModels();
      const models = await initPromise;
      return { ok: true, models };
    }

    case 'OFFSCREEN_SCAN_PAGE': {
      await ensureInitialized();
      const verdict = await engine.scanPage(msg.payload, msg.options as BrowserScanOptions);
      return { ok: true, verdict };
    }

    case 'OFFSCREEN_SCAN_LINKS': {
      await ensureInitialized();
      const verdicts = await Promise.all(
        msg.payload.links.map((item) => engine.scanLink(item, msg.options as BrowserScanOptions)),
      );
      return { ok: true, verdicts };
    }

    case 'OFFSCREEN_SCAN_BUTTONS': {
      await ensureInitialized();
      const verdicts = await Promise.all(
        msg.payload.buttons.map((item) =>
          engine.scanButton(item, msg.options as BrowserScanOptions),
        ),
      );
      return { ok: true, verdicts };
    }

    case 'OFFSCREEN_SCAN_EMAIL': {
      await ensureInitialized();
      const verdict = await engine.scanEmail(msg.payload, msg.options as BrowserScanOptions);
      return { ok: true, verdict };
    }

    case 'OFFSCREEN_SCAN_AD': {
      await ensureInitialized();
      const verdict = await engine.scanAdOrImage(msg.payload, msg.options as BrowserScanOptions);
      return { ok: true, verdict };
    }
  }
}

chrome.runtime.onMessage.addListener((raw: unknown, _sender, sendResponse) => {
  if (
    typeof raw !== 'object' ||
    raw === null ||
    !('target' in raw) ||
    (raw as { target?: unknown }).target !== 'offscreen'
  ) {
    return false;
  }

  void handleOffscreenRequest(raw as OffscreenRequest)
    .then((result) => sendResponse(result))
    .catch((err: unknown) => {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    });
  return true;
});

try {
  chrome.runtime.sendMessage({ type: 'OFFSCREEN_READY' }, () => {
    void chrome.runtime.lastError;
  });
} catch {
  // Ignore if service worker is not listening yet; OFFSCREEN_PING handles readiness too.
}

// Warm up from OPFS immediately when the offscreen document starts.
void ensureInitialized();
