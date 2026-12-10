import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import type { ScanHistoryEntry } from '@scam-shield/protocol';
import type { DashboardSnapshot } from '../messages.js';
import {
  addAllowlist,
  addBlocklist,
  cancelModelDownload,
  clearHistory,
  copyText,
  deleteModels,
  downloadModels,
  getDashboardSnapshot,
  getStoredTheme,
  hasLinkedLocalFolder,
  importLocalModelsFromFileList,
  onDashboardSnapshotUpdate,
  onThemeChange,
  pickAndImportLocalModelsFolder,
  reloadModels,
  removeAllowlist,
  removeBlocklist,
  resyncLinkedLocalModelsFolder,
  setStoredTheme,
  supportsDirectoryPicker,
  updateSettings,
  type ThemeMode,
} from './api.js';
import { ActivityView } from './components/ActivityView.js';
import { HeaderBar, type ViewId } from './components/HeaderBar.js';
import { ModelsView } from './components/ModelsView.js';
import { OverviewView } from './components/OverviewView.js';
import { RulesListsView } from './components/RulesListsView.js';
import { ScannerLabView } from './components/ScannerLabView.js';

function getInitialViewFromQuery(): ViewId {
  const params = new URLSearchParams(window.location.search);
  const tab = params.get('tab');
  if (
    tab === 'overview' ||
    tab === 'scanner' ||
    tab === 'activity' ||
    tab === 'models' ||
    tab === 'rules'
  ) {
    return tab;
  }
  if (params.get('setup') === '1') {
    return 'models';
  }
  return 'overview';
}

export function App() {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<ViewId>(getInitialViewFromQuery);
  const [selectedActivityId, setSelectedActivityId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [scannerInitialUrl, setScannerInitialUrl] = useState<string | null>(null);

  const [downloading, setDownloading] = useState(false);
  const [importingFolder, setImportingFolder] = useState(false);
  const [linkedFolderAvailable, setLinkedFolderAvailable] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>('dark');
  const [nowMs, setNowMs] = useState(() => Date.now());

  const folderFallbackInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    void getStoredTheme().then((saved) => {
      if (active) setTheme(saved);
    });
    const unsubTheme = onThemeChange((next) => {
      if (active) setTheme(next);
    });
    return () => {
      active = false;
      unsubTheme();
    };
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') root.classList.add('dark');
    else root.classList.remove('dark');
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', theme);
  }, [theme]);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    getDashboardSnapshot()
      .then((snap) => {
        if (active) setSnapshot(snap);
      })
      .catch((err: unknown) => {
        if (active) setLoadError(err instanceof Error ? err.message : String(err));
      });

    void hasLinkedLocalFolder().then((linked) => {
      if (active) setLinkedFolderAvailable(linked);
    });

    const unsubscribe = onDashboardSnapshotUpdate((snap) => {
      if (active) {
        setSnapshot(snap);
        setNowMs(Date.now());
      }
    });
    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  const runSnapshotAction = useCallback(async (fn: () => Promise<DashboardSnapshot>) => {
    setActionError(null);
    try {
      const next = await fn();
      setSnapshot(next);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const threatsCount = useMemo(() => {
    if (!snapshot) return 0;
    return snapshot.history.filter((entry) => entry.level === 'scam').length;
  }, [snapshot]);

  useEffect(() => {
    if (!snapshot) {
      document.title = 'scam-shield';
      return;
    }
    document.title = threatsCount > 0 ? `(${threatsCount}) scam-shield` : 'scam-shield';
  }, [snapshot, threatsCount]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target;
      const isInputFocused =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target instanceof HTMLElement && target.isContentEditable);

      if (isInputFocused || event.metaKey || event.ctrlKey || event.altKey) return;

      const viewByKey: Record<string, ViewId> = {
        '1': 'overview',
        '2': 'scanner',
        '3': 'activity',
        '4': 'models',
        '5': 'rules',
      };
      const nextView = viewByKey[event.key];
      if (nextView) {
        event.preventDefault();
        setActiveView(nextView);
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleCopyUrl = useCallback((entry: ScanHistoryEntry) => {
    setActionError(null);
    void copyText(entry.urlDisplay)
      .then(() => {
        setCopiedId(entry.id);
        window.setTimeout(() => {
          setCopiedId((curr) => (curr === entry.id ? null : curr));
        }, 1500);
      })
      .catch((err: unknown) => {
        setActionError(err instanceof Error ? err.message : String(err));
      });
  }, []);

  const handleTrustDomain = useCallback(
    (domain: string) => {
      void runSnapshotAction(() => addAllowlist(domain));
    },
    [runSnapshotAction],
  );

  const handleBlockDomain = useCallback(
    (domain: string) => {
      void runSnapshotAction(() => addBlocklist(domain));
    },
    [runSnapshotAction],
  );

  const handleInspectUrlInScanner = useCallback((url: string) => {
    setScannerInitialUrl(url);
    setActiveView('scanner');
  }, []);

  const handleInspectEntryInScanner = useCallback((entry: ScanHistoryEntry) => {
    setScannerInitialUrl(entry.urlDisplay);
    setActiveView('scanner');
  }, []);

  const handleOpenActivityEntry = useCallback((entry: ScanHistoryEntry) => {
    setSelectedActivityId(entry.id);
    setActiveView('activity');
  }, []);

  const handleUpdateThreshold = useCallback(
    (blockThreshold: number) => {
      if (!snapshot) return;
      const warnThreshold = Math.min(snapshot.settings.warnThreshold, blockThreshold - 15);
      void runSnapshotAction(() =>
        updateSettings({
          blockThreshold,
          warnThreshold: Math.max(15, warnThreshold),
        }),
      );
    },
    [snapshot, runSnapshotAction],
  );

  const handleDownloadModels = useCallback(async () => {
    setDownloading(true);
    setActionError(null);
    setImportNotice(null);
    try {
      const next = await downloadModels();
      setSnapshot(next);
      setLinkedFolderAvailable(false);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setDownloading(false);
    }
  }, []);

  const handleChooseLocalFolder = useCallback(async () => {
    setActionError(null);
    setImportNotice(null);
    if (!supportsDirectoryPicker()) {
      folderFallbackInputRef.current?.click();
      return;
    }

    setImportingFolder(true);
    try {
      const imported = await pickAndImportLocalModelsFolder();
      if (!imported) return;
      setSnapshot(imported.snapshot);
      setLinkedFolderAvailable(true);
      const summary = `Loaded ${imported.result.importedModels.join(' + ')} model(s) from "${imported.result.folderName}".`;
      if (imported.result.missingModels.length > 0) {
        const missingNames = imported.result.missingModels.map((m) => m.id).join(', ');
        setImportNotice(`${summary} Missing: ${missingNames}.`);
      } else {
        setImportNotice(summary);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setImportingFolder(false);
    }
  }, []);

  const handleFallbackFolderSelected = useCallback(async (e: ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    setActionError(null);
    setImportNotice(null);
    setImportingFolder(true);
    try {
      const imported = await importLocalModelsFromFileList(files);
      setSnapshot(imported.snapshot);
      setLinkedFolderAvailable(false);
      setImportNotice(
        `Loaded ${imported.result.importedModels.join(' + ')} model(s) from "${imported.result.folderName}".`,
      );
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setImportingFolder(false);
      e.target.value = '';
    }
  }, []);

  const handleResyncLocalFolder = useCallback(async () => {
    setActionError(null);
    setImportNotice(null);
    setImportingFolder(true);
    try {
      const imported = await resyncLinkedLocalModelsFolder();
      setSnapshot(imported.snapshot);
      setImportNotice(
        `Re-synced ${imported.result.importedModels.join(' + ')} model(s) from "${imported.result.folderName}".`,
      );
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setImportingFolder(false);
    }
  }, []);

  if (loadError) {
    return (
      <div className="flex h-screen items-center justify-center bg-oc-bg dark:bg-oc-dark-bg p-6">
        <div className="max-w-lg rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-4 py-3 text-xs text-oc-error dark:text-oc-dark-error space-y-1">
          <div className="font-semibold uppercase tracking-wider">Startup Error</div>
          <div className="text-oc-text dark:text-oc-dark-text">{loadError}</div>
        </div>
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div className="flex h-screen bg-oc-bg dark:bg-oc-dark-bg px-4 py-6 text-xs text-oc-muted dark:text-oc-dark-muted">
        Loading
      </div>
    );
  }

  const readyModelsCount =
    (snapshot.models.text.state === 'ready' ? 1 : 0) +
    (snapshot.models.vision.state === 'ready' ? 1 : 0);
  const modelsReady = readyModelsCount === 2;
  const modelsBusy =
    downloading ||
    snapshot.models.text.state === 'downloading' ||
    snapshot.models.vision.state === 'downloading' ||
    snapshot.models.text.state === 'loading' ||
    snapshot.models.vision.state === 'loading';

  const handleToggleProtection = () =>
    void runSnapshotAction(() =>
      updateSettings({
        protectionEnabled: !snapshot.settings.protectionEnabled,
      }),
    );

  const handleToggleTextModel = (enableTextModel: boolean) =>
    void runSnapshotAction(() => updateSettings({ enableTextModel }));

  const handleToggleVisionModel = (enableVisionModel: boolean) =>
    void runSnapshotAction(() => updateSettings({ enableVisionModel }));

  return (
    <div className="flex h-screen flex-col bg-oc-bg text-oc-text dark:bg-oc-dark-bg dark:text-oc-dark-text">
      <input
        ref={folderFallbackInputRef}
        type="file"
        multiple
        webkitdirectory=""
        onChange={(e) => void handleFallbackFolderSelected(e)}
        className="hidden"
      />

      <HeaderBar
        activeView={activeView}
        threatsCount={threatsCount}
        protectionEnabled={snapshot.settings.protectionEnabled}
        readyModelsCount={readyModelsCount}
        modelsBusy={modelsBusy || importingFolder}
        theme={theme}
        onSelectView={setActiveView}
        onToggleProtection={handleToggleProtection}
        onToggleTheme={() => {
          const next: ThemeMode = theme === 'dark' ? 'light' : 'dark';
          setTheme(next);
          void setStoredTheme(next);
        }}
      />

      {!modelsReady && activeView !== 'models' && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-1.5 text-xs text-oc-attention dark:text-oc-dark-attention">
          <span className="truncate">Offline AI models not installed ({readyModelsCount}/2)</span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={modelsBusy || importingFolder}
              onClick={() => void handleDownloadModels()}
              className="shrink-0 rounded-sm border border-oc-attention dark:border-oc-dark-attention px-2 py-0.5 text-2xs hover:bg-oc-element dark:hover:bg-oc-dark-element disabled:opacity-50"
            >
              Download (~119 MB)
            </button>
            <button
              type="button"
              disabled={modelsBusy || importingFolder}
              onClick={() => void handleChooseLocalFolder()}
              className="shrink-0 rounded-sm border border-oc-attention dark:border-oc-dark-attention px-2 py-0.5 text-2xs hover:bg-oc-element dark:hover:bg-oc-dark-element disabled:opacity-50"
            >
              Choose folder
            </button>
          </div>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="flex shrink-0 items-center justify-between gap-3 border-b border-oc-border dark:border-oc-dark-border bg-oc-errorBg dark:bg-oc-dark-errorBg px-4 py-1.5 text-xs text-oc-error dark:text-oc-dark-error"
        >
          <span className="truncate">{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            className="shrink-0 px-1 text-sm"
            aria-label="Dismiss error"
          >
            ×
          </button>
        </div>
      )}

      {activeView === 'overview' && (
        <OverviewView
          snapshot={snapshot}
          nowMs={nowMs}
          modelsBusy={modelsBusy || importingFolder}
          onToggleProtection={handleToggleProtection}
          onUpdateThreshold={handleUpdateThreshold}
          onToggleTextModel={handleToggleTextModel}
          onToggleVisionModel={handleToggleVisionModel}
          onDownloadModels={() => void handleDownloadModels()}
          onCancelDownload={() =>
            void cancelModelDownload().catch((err: unknown) =>
              setActionError(err instanceof Error ? err.message : String(err)),
            )
          }
          onChooseLocalFolder={() => void handleChooseLocalFolder()}
          onTrustDomain={handleTrustDomain}
          onOpenView={setActiveView}
          onInspectUrlInScanner={handleInspectUrlInScanner}
          onOpenActivityEntry={handleOpenActivityEntry}
        />
      )}

      {activeView === 'scanner' && <ScannerLabView initialUrl={scannerInitialUrl} />}

      {activeView === 'activity' && (
        <ActivityView
          history={snapshot.history}
          selectedId={selectedActivityId}
          copiedId={copiedId}
          nowMs={nowMs}
          onSelectId={setSelectedActivityId}
          onCopyUrl={handleCopyUrl}
          onTrustDomain={handleTrustDomain}
          onBlockDomain={handleBlockDomain}
          onInspectInScanner={handleInspectEntryInScanner}
          onClearHistory={() => void runSnapshotAction(() => clearHistory())}
          onOpenView={setActiveView}
        />
      )}

      {activeView === 'models' && (
        <ModelsView
          snapshot={snapshot}
          modelsBusy={modelsBusy}
          importingFolder={importingFolder}
          linkedFolderAvailable={linkedFolderAvailable}
          importNotice={importNotice}
          onDownloadModels={() => void handleDownloadModels()}
          onCancelDownload={() =>
            void cancelModelDownload().catch((err: unknown) =>
              setActionError(err instanceof Error ? err.message : String(err)),
            )
          }
          onChooseLocalFolder={() => void handleChooseLocalFolder()}
          onResyncLocalFolder={() => void handleResyncLocalFolder()}
          onReloadModels={() => void runSnapshotAction(() => reloadModels())}
          onDeleteModels={() => {
            setImportNotice(null);
            setLinkedFolderAvailable(false);
            void runSnapshotAction(() => deleteModels());
          }}
          onToggleTextModel={handleToggleTextModel}
          onToggleVisionModel={handleToggleVisionModel}
        />
      )}

      {activeView === 'rules' && (
        <RulesListsView
          snapshot={snapshot}
          onUpdateThreshold={handleUpdateThreshold}
          onAddAllowlist={handleTrustDomain}
          onRemoveAllowlist={(domain) => void runSnapshotAction(() => removeAllowlist(domain))}
          onAddBlocklist={handleBlockDomain}
          onRemoveBlocklist={(domain) => void runSnapshotAction(() => removeBlocklist(domain))}
        />
      )}
    </div>
  );
}
