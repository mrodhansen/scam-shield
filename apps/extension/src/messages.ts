import type {
  AppSettingsPatch,
  ScanAdOrImageRequest,
  ScanBatchRequest,
  ScanButtonBatchRequest,
  ScanEmailRequest,
  ScanHistoryEntry,
  ScanPageRequest,
  ScanVerdict,
} from '@scam-shield/protocol';
import type { BrowserModelsStatus, BrowserScanOptions } from './browser-engine.js';
import type { ExtensionSettings, ExtensionStats } from './store.js';

export interface TabProtectionSnapshot {
  tabId: number;
  url: string;
  hostname: string;
  pageVerdict: ScanVerdict | null;
  blockedItemsCount: number;
  warnedItemsCount: number;
  unlockedUrl: string | null;
}

export interface DashboardSnapshot {
  settings: ExtensionSettings;
  models: BrowserModelsStatus;
  stats: ExtensionStats;
  history: ScanHistoryEntry[];
}

export interface PopupStateResponse {
  ok: true;
  settings: ExtensionSettings;
  models: BrowserModelsStatus;
  tab: TabProtectionSnapshot | null;
}

export type RuntimeRequest =
  | { type: 'SCAN_PAGE'; payload: ScanPageRequest }
  | { type: 'SCAN_LINKS'; payload: ScanBatchRequest }
  | { type: 'SCAN_BUTTONS'; payload: ScanButtonBatchRequest }
  | { type: 'SCAN_EMAIL'; payload: ScanEmailRequest }
  | { type: 'SCAN_AD'; payload: ScanAdOrImageRequest }
  | { type: 'TAB_UNLOCKED'; url: string }
  | { type: 'TAB_RELOCKED' }
  | { type: 'CLOSE_CURRENT_TAB' }
  | { type: 'TRUST_DOMAIN'; domain: string }
  | { type: 'UNTRUST_DOMAIN'; domain: string }
  | { type: 'BLOCK_DOMAIN'; domain: string }
  | { type: 'UNBLOCK_DOMAIN'; domain: string }
  | { type: 'GET_POPUP_STATE'; tabId: number }
  | { type: 'GET_DASHBOARD_SNAPSHOT' }
  | { type: 'UPDATE_SETTINGS'; patch: AppSettingsPatch }
  | { type: 'CLEAR_HISTORY' }
  | { type: 'DOWNLOAD_MODELS' }
  | { type: 'CANCEL_MODEL_DOWNLOAD' }
  | { type: 'RELOAD_MODELS' }
  | { type: 'DELETE_MODELS' }
  | { type: 'TEST_SCAN_PAGE'; payload: ScanPageRequest }
  | { type: 'TEST_SCAN_EMAIL'; payload: ScanEmailRequest }
  | { type: 'RESCAN_TAB'; tabId: number }
  | { type: 'OPEN_DASHBOARD'; tab?: 'overview' | 'scanner' | 'activity' | 'models' | 'rules' }
  | { type: 'OFFSCREEN_READY' }
  | { type: 'MODELS_STATUS_PUSH'; models: BrowserModelsStatus };

export type OffscreenRequest =
  | { target: 'offscreen'; type: 'OFFSCREEN_PING' }
  | { target: 'offscreen'; type: 'OFFSCREEN_GET_MODELS' }
  | { target: 'offscreen'; type: 'OFFSCREEN_DOWNLOAD_MODELS' }
  | { target: 'offscreen'; type: 'OFFSCREEN_CANCEL_DOWNLOAD' }
  | { target: 'offscreen'; type: 'OFFSCREEN_RELOAD_MODELS' }
  | { target: 'offscreen'; type: 'OFFSCREEN_DELETE_MODELS' }
  | {
      target: 'offscreen';
      type: 'OFFSCREEN_SCAN_PAGE';
      payload: ScanPageRequest;
      options: BrowserScanOptions;
    }
  | {
      target: 'offscreen';
      type: 'OFFSCREEN_SCAN_LINKS';
      payload: ScanBatchRequest;
      options: BrowserScanOptions;
    }
  | {
      target: 'offscreen';
      type: 'OFFSCREEN_SCAN_BUTTONS';
      payload: ScanButtonBatchRequest;
      options: BrowserScanOptions;
    }
  | {
      target: 'offscreen';
      type: 'OFFSCREEN_SCAN_EMAIL';
      payload: ScanEmailRequest;
      options: BrowserScanOptions;
    }
  | {
      target: 'offscreen';
      type: 'OFFSCREEN_SCAN_AD';
      payload: ScanAdOrImageRequest;
      options: BrowserScanOptions;
    };
