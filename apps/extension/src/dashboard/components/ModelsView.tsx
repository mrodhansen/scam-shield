import type { SingleModelStatus } from '@scam-shield/protocol';
import type { DashboardSnapshot } from '../../messages.js';
import { formatMegabytes, modelStateLabel } from '../format.js';
import { StatusDot, modelStateToTone, toneTextClass } from './StatusDot.js';

interface ModelsViewProps {
  snapshot: DashboardSnapshot;
  modelsBusy: boolean;
  importingFolder: boolean;
  linkedFolderAvailable: boolean;
  importNotice: string | null;
  onDownloadModels: () => void;
  onCancelDownload: () => void;
  onChooseLocalFolder: () => void;
  onResyncLocalFolder: () => void;
  onReloadModels: () => void;
  onDeleteModels: () => void;
  onToggleTextModel: (enabled: boolean) => void;
  onToggleVisionModel: (enabled: boolean) => void;
}

interface ModelCardProps {
  title: string;
  typicalLatency: string;
  model: SingleModelStatus;
  enabled: boolean;
  onToggleEnabled: (enabled: boolean) => void;
}

function ModelCard({
  title,
  typicalLatency,
  model,
  enabled,
  onToggleEnabled,
}: ModelCardProps) {
  const tone = modelStateToTone(model.state);
  const pct =
    model.expectedBytes > 0
      ? Math.min(100, Math.round((model.downloadedBytes / model.expectedBytes) * 100))
      : 0;

  return (
    <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
      <div className="flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <StatusDot tone={tone} size="sm" />
          <span className="truncate text-xs font-semibold text-oc-text dark:text-oc-dark-text">
            {title}
          </span>
          <span className={`shrink-0 text-2xs uppercase tracking-wider ${toneTextClass(tone)}`}>
            {modelStateLabel(model.state)}
          </span>
        </div>

        <label className="flex shrink-0 items-center gap-1.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle cursor-pointer">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => onToggleEnabled(e.target.checked)}
            className="cursor-pointer"
          />
          <span>{enabled ? 'On' : 'Off'}</span>
        </label>
      </div>

      <div className="flex flex-1 flex-col justify-between gap-3.5 p-4">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-2xs">
            <span className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Storage
            </span>
            <span className="tabular-nums text-oc-text dark:text-oc-dark-text">
              {formatMegabytes(model.downloadedBytes)} / {formatMegabytes(model.expectedBytes)} (
              {pct}%)
            </span>
          </div>

          <div className="h-1.5 w-full overflow-hidden rounded-sm bg-oc-element dark:bg-oc-dark-element">
            <div
              className={`h-full transition-all duration-150 ${
                model.state === 'error'
                  ? 'bg-oc-error dark:bg-oc-dark-error'
                  : model.state === 'ready'
                    ? 'bg-oc-done dark:bg-oc-dark-done'
                    : 'bg-oc-running dark:bg-oc-dark-running'
              }`}
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>

        <dl className="grid grid-cols-1 gap-2 rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg p-3 text-2xs sm:grid-cols-2">
          <div className="min-w-0">
            <dt className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">Repo</dt>
            <dd className="mt-0.5 truncate text-oc-text dark:text-oc-dark-text" title={model.repoId}>
              {model.repoId}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">File</dt>
            <dd
              className="mt-0.5 truncate text-oc-subtle dark:text-oc-dark-subtle"
              title={model.fileName}
            >
              {model.fileName}
            </dd>
          </div>
          <div>
            <dt className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Runtime
            </dt>
            <dd className="mt-0.5 text-oc-text dark:text-oc-dark-text">ONNX WASM (8-bit)</dd>
          </div>
          <div>
            <dt className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">Speed</dt>
            <dd className="mt-0.5 tabular-nums text-oc-accent dark:text-oc-dark-accent">
              {typicalLatency}
            </dd>
          </div>
        </dl>

        {model.error && (
          <div className="rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-3 py-2 text-xs text-oc-error dark:text-oc-dark-error">
            {model.error}
          </div>
        )}
      </div>
    </section>
  );
}

export function ModelsView({
  snapshot,
  modelsBusy,
  importingFolder,
  linkedFolderAvailable,
  importNotice,
  onDownloadModels,
  onCancelDownload,
  onChooseLocalFolder,
  onResyncLocalFolder,
  onReloadModels,
  onDeleteModels,
  onToggleTextModel,
  onToggleVisionModel,
}: ModelsViewProps) {
  const readyCount =
    (snapshot.models.text.state === 'ready' ? 1 : 0) +
    (snapshot.models.vision.state === 'ready' ? 1 : 0);
  const modelsReady = readyCount === 2;
  const hasStoredBytes =
    snapshot.models.text.downloadedBytes > 0 || snapshot.models.vision.downloadedBytes > 0;
  const totalBytes =
    snapshot.models.text.expectedBytes + snapshot.models.vision.expectedBytes;

  return (
    <main className="min-h-0 flex-1 overflow-y-auto p-4">
      <div className="mx-auto max-w-6xl space-y-4">
        <section className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
          <div className="flex flex-col justify-between gap-3 px-4 py-3 lg:flex-row lg:items-center">
            <div className="flex items-center gap-2.5 min-w-0">
              <StatusDot
                tone={modelsBusy || importingFolder ? 'running' : modelsReady ? 'done' : 'attention'}
                size="md"
              />
              <h2 className="text-base font-semibold text-oc-text dark:text-oc-dark-text">
                Offline AI Models
              </h2>
              <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs tabular-nums text-oc-subtle dark:text-oc-dark-subtle">
                {readyCount}/2 · {formatMegabytes(totalBytes)}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 lg:shrink-0">
              <button
                type="button"
                disabled={modelsBusy || importingFolder}
                onClick={onChooseLocalFolder}
                className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-text dark:text-oc-dark-text hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive disabled:opacity-50"
              >
                {importingFolder ? 'Importing...' : 'Choose local folder'}
              </button>
              {linkedFolderAvailable && (
                <button
                  type="button"
                  disabled={modelsBusy || importingFolder}
                  onClick={onResyncLocalFolder}
                  className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text disabled:opacity-50"
                >
                  Re-sync folder
                </button>
              )}
              <button
                type="button"
                disabled={modelsBusy || importingFolder}
                onClick={onReloadModels}
                className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text disabled:opacity-50"
              >
                Reload
              </button>
              {hasStoredBytes && !modelsBusy && (
                <button
                  type="button"
                  disabled={importingFolder}
                  onClick={onDeleteModels}
                  className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-muted dark:text-oc-dark-muted hover:text-oc-error dark:hover:text-oc-dark-error disabled:opacity-50"
                >
                  Remove
                </button>
              )}
              {modelsBusy ? (
                <button
                  type="button"
                  onClick={onCancelDownload}
                  className="rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-3 py-1.5 text-xs font-medium text-oc-error dark:text-oc-dark-error"
                >
                  Cancel
                </button>
              ) : (
                <button
                  type="button"
                  disabled={importingFolder}
                  onClick={onDownloadModels}
                  className="rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-3 py-1.5 text-xs font-medium text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover disabled:opacity-50"
                >
                  {modelsReady ? 'Verify' : 'Download (~119 MB)'}
                </button>
              )}
            </div>
          </div>
        </section>

        {!modelsReady && !modelsBusy && !importingFolder && (
          <section className="flex flex-col justify-between gap-3 rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-3 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2 text-xs text-oc-attention dark:text-oc-dark-attention">
              <StatusDot tone="attention" size="sm" />
              <span>Models not found ({readyCount}/2)</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onDownloadModels}
                className="rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-panel dark:bg-oc-dark-panel px-3 py-1 text-xs font-medium text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover"
              >
                Download (~119 MB)
              </button>
              <button
                type="button"
                onClick={onChooseLocalFolder}
                className="rounded-sm border border-oc-attention dark:border-oc-dark-attention bg-oc-panel dark:bg-oc-dark-panel px-3 py-1 text-xs font-medium text-oc-attention dark:text-oc-dark-attention hover:bg-oc-hover dark:hover:bg-oc-dark-hover"
              >
                Choose local folder
              </button>
            </div>
          </section>
        )}

        {importNotice && (
          <div className="rounded-sm border border-oc-done dark:border-oc-dark-done bg-oc-doneBg dark:bg-oc-dark-doneBg px-4 py-2 text-xs text-oc-done dark:text-oc-dark-done">
            {importNotice}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <ModelCard
            title="BERT-Small · Text"
            typicalLatency="~4–15 ms"
            model={snapshot.models.text}
            enabled={snapshot.settings.enableTextModel}
            onToggleEnabled={onToggleTextModel}
          />

          <ModelCard
            title="SigLIP 2 · Vision"
            typicalLatency="~60 ms"
            model={snapshot.models.vision}
            enabled={snapshot.settings.enableVisionModel}
            onToggleEnabled={onToggleVisionModel}
          />
        </div>

        <dl className="grid grid-cols-1 gap-3 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel p-4 text-xs md:grid-cols-3">
          <div className="min-w-0">
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Storage
            </dt>
            <dd
              className="mt-0.5 truncate text-oc-text dark:text-oc-dark-text"
              title={snapshot.models.modelsDir}
            >
              {snapshot.models.modelsDir}
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Network
            </dt>
            <dd className="mt-0.5 font-medium text-oc-done dark:text-oc-dark-done">
              {snapshot.models.offlineOnlyEnforced ? 'Offline only' : 'Downloading'}
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Order
            </dt>
            <dd className="mt-0.5 text-oc-subtle dark:text-oc-dark-subtle">
              Rules &rarr; Text &rarr; Vision
            </dd>
          </div>
        </dl>
      </div>
    </main>
  );
}
