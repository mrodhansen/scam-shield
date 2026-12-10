import type {
  AppSettingsPatch,
  ScanEmailRequest,
  ScanPageRequest,
  ScanVerdict,
} from '@scam-shield/protocol';
import type { DashboardSnapshot, RuntimeRequest } from '../messages.js';
import {
  getLinkedDirectoryHandle,
  importModelsFromDirectoryHandle,
  importModelsFromFileList,
  type FolderImportResult,
  type ModelTransferProgress,
} from '../model-storage.js';

export type ThemeMode = 'dark' | 'light';
const THEME_STORAGE_KEY = 'scamShieldTheme';

interface DirectoryPickerWindow extends Window {
  showDirectoryPicker?: (options?: {
    id?: string;
    mode?: 'read' | 'readwrite';
  }) => Promise<FileSystemDirectoryHandle>;
}

interface PermissionCapableHandle extends FileSystemDirectoryHandle {
  queryPermission?: (descriptor?: { mode?: 'read' | 'readwrite' }) => Promise<PermissionState>;
  requestPermission?: (descriptor?: { mode?: 'read' | 'readwrite' }) => Promise<PermissionState>;
}

function sendRuntimeOnce<T extends { ok: boolean; error?: string }>(
  message: RuntimeRequest,
): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response: T | undefined) => {
      const err = chrome.runtime.lastError;
      if (err) {
        reject(new Error(err.message));
        return;
      }
      if (!response) {
        reject(new Error('No response from Scam Shield background worker.'));
        return;
      }
      if (!response.ok) {
        reject(new Error(response.error ?? 'Extension action failed.'));
        return;
      }
      resolve(response);
    });
  });
}

async function sendRuntime<T extends { ok: boolean; error?: string }>(
  message: RuntimeRequest,
): Promise<T> {
  try {
    return await sendRuntimeOnce<T>(message);
  } catch (err) {
    const text = err instanceof Error ? err.message : String(err);
    if (!text.includes('Receiving end does not exist')) {
      throw err;
    }
    await new Promise((r) => setTimeout(r, 150));
    return sendRuntimeOnce<T>(message);
  }
}

export async function getStoredTheme(): Promise<ThemeMode> {
  const items = await chrome.storage.local.get([THEME_STORAGE_KEY]);
  return items[THEME_STORAGE_KEY] === 'light' ? 'light' : 'dark';
}

export async function setStoredTheme(theme: ThemeMode): Promise<void> {
  await chrome.storage.local.set({ [THEME_STORAGE_KEY]: theme });
}

export function onThemeChange(listener: (theme: ThemeMode) => void): () => void {
  const handler = (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => {
    if (areaName !== 'local') return;
    const next = changes[THEME_STORAGE_KEY]?.newValue;
    if (next === 'dark' || next === 'light') {
      listener(next);
    }
  };
  chrome.storage.onChanged.addListener(handler);
  return () => chrome.storage.onChanged.removeListener(handler);
}

export function supportsDirectoryPicker(): boolean {
  return typeof (window as DirectoryPickerWindow).showDirectoryPicker === 'function';
}

export async function getDashboardSnapshot(): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'GET_DASHBOARD_SNAPSHOT',
  });
  return res.snapshot;
}

export function onDashboardSnapshotUpdate(listener: (snapshot: DashboardSnapshot) => void): () => void {
  const handler = (raw: unknown) => {
    if (
      typeof raw === 'object' &&
      raw !== null &&
      'type' in raw &&
      (raw as { type?: unknown }).type === 'DASHBOARD_SNAPSHOT_PUSH' &&
      'snapshot' in raw
    ) {
      listener((raw as { snapshot: DashboardSnapshot }).snapshot);
    }
  };
  chrome.runtime.onMessage.addListener(handler);
  return () => chrome.runtime.onMessage.removeListener(handler);
}

export async function updateSettings(patch: AppSettingsPatch): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'UPDATE_SETTINGS',
    patch,
  });
  return res.snapshot;
}

export async function addAllowlist(domain: string): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'TRUST_DOMAIN',
    domain,
  });
  return res.snapshot;
}

export async function removeAllowlist(domain: string): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'UNTRUST_DOMAIN',
    domain,
  });
  return res.snapshot;
}

export async function addBlocklist(domain: string): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'BLOCK_DOMAIN',
    domain,
  });
  return res.snapshot;
}

export async function removeBlocklist(domain: string): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'UNBLOCK_DOMAIN',
    domain,
  });
  return res.snapshot;
}

export async function clearHistory(): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'CLEAR_HISTORY',
  });
  return res.snapshot;
}

export async function downloadModels(): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'DOWNLOAD_MODELS',
  });
  return res.snapshot;
}

export async function cancelModelDownload(): Promise<void> {
  await sendRuntime<{ ok: true }>({ type: 'CANCEL_MODEL_DOWNLOAD' });
}

export async function reloadModels(): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'RELOAD_MODELS',
  });
  return res.snapshot;
}

export async function deleteModels(): Promise<DashboardSnapshot> {
  const res = await sendRuntime<{ ok: true; snapshot: DashboardSnapshot }>({
    type: 'DELETE_MODELS',
  });
  return res.snapshot;
}

export async function testScanPage(payload: ScanPageRequest): Promise<ScanVerdict> {
  const res = await sendRuntime<{ ok: true; verdict: ScanVerdict }>({
    type: 'TEST_SCAN_PAGE',
    payload,
  });
  return res.verdict;
}

export async function testScanEmail(payload: ScanEmailRequest): Promise<ScanVerdict> {
  const res = await sendRuntime<{ ok: true; verdict: ScanVerdict }>({
    type: 'TEST_SCAN_EMAIL',
    payload,
  });
  return res.verdict;
}

export async function copyText(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}

export async function pickAndImportLocalModelsFolder(
  onProgress?: (event: ModelTransferProgress) => void,
): Promise<{ result: FolderImportResult; snapshot: DashboardSnapshot } | null> {
  const picker = (window as DirectoryPickerWindow).showDirectoryPicker;
  if (!picker) {
    throw new Error('Directory picker unavailable — use folder upload fallback.');
  }

  let dirHandle: FileSystemDirectoryHandle;
  try {
    dirHandle = await picker({ id: 'scam-shield-models', mode: 'read' });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return null;
    }
    throw err;
  }

  const result = await importModelsFromDirectoryHandle(dirHandle, onProgress);
  const snapshot = await reloadModels();
  return { result, snapshot };
}

export async function importLocalModelsFromFileList(
  files: FileList,
  onProgress?: (event: ModelTransferProgress) => void,
): Promise<{ result: FolderImportResult; snapshot: DashboardSnapshot }> {
  const result = await importModelsFromFileList(files, onProgress);
  const snapshot = await reloadModels();
  return { result, snapshot };
}

export async function resyncLinkedLocalModelsFolder(
  onProgress?: (event: ModelTransferProgress) => void,
): Promise<{ result: FolderImportResult; snapshot: DashboardSnapshot }> {
  const handle = (await getLinkedDirectoryHandle()) as PermissionCapableHandle | null;
  if (!handle) {
    throw new Error('No local models folder linked yet. Click Choose folder first.');
  }
  if (typeof handle.queryPermission === 'function') {
    const state = await handle.queryPermission({ mode: 'read' });
    if (state !== 'granted' && typeof handle.requestPermission === 'function') {
      const requested = await handle.requestPermission({ mode: 'read' });
      if (requested !== 'granted') {
        throw new Error(`Read permission was denied for folder "${handle.name}".`);
      }
    }
  }
  const result = await importModelsFromDirectoryHandle(handle, onProgress);
  const snapshot = await reloadModels();
  return { result, snapshot };
}

export async function hasLinkedLocalFolder(): Promise<boolean> {
  const handle = await getLinkedDirectoryHandle().catch(() => null);
  return handle !== null;
}
