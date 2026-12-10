import { useState, type FormEvent } from 'react';
import {
  EMPTY_CODE_INSPECTION,
  type ScanHistoryEntry,
  type ScanVerdict,
} from '@scam-shield/protocol';
import type { DashboardSnapshot } from '../../messages.js';
import { testScanPage } from '../api.js';
import {
  LEVEL_LABELS,
  actionLabel,
  formatMegabytes,
  formatRelativeTime,
  modelStateLabel,
} from '../format.js';
import type { ViewId } from './HeaderBar.js';
import {
  StatusDot,
  levelToTone,
  modelStateToTone,
  toneTextClass,
  type DotTone,
} from './StatusDot.js';

interface OverviewViewProps {
  snapshot: DashboardSnapshot;
  nowMs: number;
  modelsBusy: boolean;
  onToggleProtection: () => void;
  onUpdateThreshold: (blockThreshold: number) => void;
  onToggleTextModel: (enabled: boolean) => void;
  onToggleVisionModel: (enabled: boolean) => void;
  onDownloadModels: () => void;
  onCancelDownload: () => void;
  onChooseLocalFolder: () => void;
  onTrustDomain: (domain: string) => void;
  onOpenView: (view: ViewId) => void;
  onInspectUrlInScanner: (url: string) => void;
  onOpenActivityEntry: (entry: ScanHistoryEntry) => void;
}

export function OverviewView({
  snapshot,
  nowMs,
  modelsBusy,
  onToggleProtection,
  onUpdateThreshold,
  onToggleTextModel,
  onToggleVisionModel,
  onDownloadModels,
  onCancelDownload,
  onChooseLocalFolder,
  onTrustDomain,
  onOpenView,
  onInspectUrlInScanner,
  onOpenActivityEntry,
}: OverviewViewProps) {
  const [quickUrl, setQuickUrl] = useState('');
  const [quickRunning, setQuickRunning] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);
  const [quickVerdict, setQuickVerdict] = useState<ScanVerdict | null>(null);
  const [trustInput, setTrustInput] = useState('');

  const readyModelsCount =
    (snapshot.models.text.state === 'ready' ? 1 : 0) +
    (snapshot.models.vision.state === 'ready' ? 1 : 0);

  let heroTone: DotTone = 'done';
  let heroTitle = 'Protection Active';
  if (!snapshot.settings.protectionEnabled) {
    heroTone = 'idle';
    heroTitle = 'Protection Paused';
  } else if (modelsBusy) {
    heroTone = 'running';
    heroTitle = 'Loading Offline AI';
  } else if (readyModelsCount < 2) {
    heroTone = 'attention';
    heroTitle = 'Rules Active · Setup AI Models';
  }

  const totalExpected =
    snapshot.models.text.expectedBytes + snapshot.models.vision.expectedBytes;
  const totalDownloaded =
    snapshot.models.text.downloadedBytes + snapshot.models.vision.downloadedBytes;
  const totalPct =
    totalExpected > 0 ? Math.min(100, Math.round((totalDownloaded / totalExpected) * 100)) : 0;

  const flaggedEntries = snapshot.history
    .filter((entry) => entry.level === 'scam' || entry.level === 'suspicious')
    .slice(0, 4);
  const recentEntries = flaggedEntries.length > 0 ? flaggedEntries : snapshot.history.slice(0, 4);

  async function handleQuickCheck(e: FormEvent) {
    e.preventDefault();
    const raw = quickUrl.trim();
    if (!raw) return;
    const normalized = /^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}`;
    setQuickRunning(true);
    setQuickError(null);
    try {
      const verdict = await testScanPage({
        url: normalized,
        title: '',
        textExcerpt: '',
        forms: {
          hasPasswordInput: false,
          hasCreditCardInput: false,
          hasSsnOrIdInput: false,
          hasSeedPhraseInput: false,
          formActions: [],
        },
        behavior: {
          isPopupWindow: false,
          hasBeforeUnloadTrap: false,
          hasFullscreenOverlayPrompt: false,
          hasAutoPlayingAudio: false,
          hasRightClickDisabled: false,
        },
        code: EMPTY_CODE_INSPECTION,
        screenshotDataUrl: null,
        includeVision: false,
      });
      setQuickVerdict(verdict);
    } catch (err) {
      setQuickError(err instanceof Error ? err.message : String(err));
    } finally {
      setQuickRunning(false);
    }
  }

  function handleQuickTrust(e: FormEvent) {
    e.preventDefault();
    const val = trustInput.trim();
    if (!val) return;
    onTrustDomain(val);
    setTrustInput('');
  }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto p-4">
      <div className="mx-auto max-w-6xl space-y-4">
        {/* Shield Status Strip */}
        <section className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
          <div className="flex flex-col justify-between gap-3 px-4 py-3 lg:flex-row lg:items-center">
            <div className="flex items-center gap-2.5 min-w-0">
              <StatusDot tone={heroTone} size="md" />
              <h2 className="text-base font-semibold text-oc-text dark:text-oc-dark-text">
                {heroTitle}
              </h2>
              <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle">
                offline
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3 lg:shrink-0">
              <dl className="grid grid-cols-4 divide-x divide-oc-border dark:divide-oc-dark-border rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg">
                <div className="px-3 py-1.5">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Scans
                  </dt>
                  <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-text dark:text-oc-dark-text">
                    {snapshot.stats.scansCompleted}
                  </dd>
                </div>
                <div className="px-3 py-1.5">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Blocked
                  </dt>
                  <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-error dark:text-oc-dark-error">
                    {snapshot.stats.threatsBlocked}
                  </dd>
                </div>
                <div className="px-3 py-1.5">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Cutoff
                  </dt>
                  <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-accent dark:text-oc-dark-accent">
                    {snapshot.settings.blockThreshold}%
                  </dd>
                </div>
                <div className="px-3 py-1.5">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    AI
                  </dt>
                  <dd
                    className={`mt-0.5 text-sm font-semibold tabular-nums ${
                      readyModelsCount === 2
                        ? 'text-oc-done dark:text-oc-dark-done'
                        : 'text-oc-attention dark:text-oc-dark-attention'
                    }`}
                  >
                    {readyModelsCount}/2
                  </dd>
                </div>
              </dl>

              <button
                type="button"
                onClick={onToggleProtection}
                className={`rounded-sm border px-3 py-2 text-xs font-medium transition-colors ${
                  snapshot.settings.protectionEnabled
                    ? 'border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text'
                    : 'border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element text-oc-text dark:text-oc-dark-text'
                }`}
              >
                {snapshot.settings.protectionEnabled ? 'Pause' : 'Resume'}
              </button>
            </div>
          </div>
        </section>

        {/* Primary 3-Column Command Grid */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {/* Card 1: Quick Link Check */}
          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-3.5 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone="running" size="sm" />
                <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                  Quick Check
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onOpenView('scanner')}
                className="text-2xs text-oc-accent dark:text-oc-dark-accent hover:underline"
              >
                Scanner &rarr;
              </button>
            </div>

            <div className="flex flex-1 flex-col justify-between gap-3 p-3.5">
              <div className="space-y-2.5">
                <form onSubmit={handleQuickCheck} className="flex gap-1.5">
                  <input
                    type="text"
                    value={quickUrl}
                    onChange={(e) => setQuickUrl(e.target.value)}
                    placeholder="https://paypa1-verify.xyz/signin"
                    aria-label="URL to check"
                    className="min-w-0 flex-1 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-text dark:text-oc-dark-text placeholder:text-oc-muted dark:placeholder:text-oc-dark-muted focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={quickRunning || !quickUrl.trim()}
                    className="shrink-0 rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-2.5 py-1.5 text-xs font-medium text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover disabled:opacity-40"
                  >
                    {quickRunning ? '...' : 'Check'}
                  </button>
                </form>

                <div className="flex flex-wrap items-center gap-1.5 text-2xs text-oc-muted dark:text-oc-dark-muted">
                  <button
                    type="button"
                    onClick={() =>
                      setQuickUrl('https://iz7lz-mi3-2an3-nfcbq-12-10-2026-aa.pages.dev/')
                    }
                    className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-1.5 py-0.5 hover:text-oc-text dark:hover:text-oc-dark-text"
                  >
                    pages.dev phish
                  </button>
                  <button
                    type="button"
                    onClick={() => setQuickUrl('https://www.roblox.com.pt/login')}
                    className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-1.5 py-0.5 hover:text-oc-text dark:hover:text-oc-dark-text"
                  >
                    roblox.com.pt
                  </button>
                </div>
              </div>

              {quickError && (
                <div className="rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-2 text-2xs text-oc-error dark:text-oc-dark-error">
                  {quickError}
                </div>
              )}

              {quickVerdict && (
                <div
                  className={`rounded-sm border px-3 py-2 text-xs space-y-1 ${
                    quickVerdict.level === 'scam'
                      ? 'border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg'
                      : quickVerdict.level === 'suspicious'
                        ? 'border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg'
                        : 'border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusDot tone={levelToTone(quickVerdict.level)} size="sm" />
                      <span
                        className={`font-semibold uppercase tracking-wider text-2xs ${toneTextClass(levelToTone(quickVerdict.level))}`}
                      >
                        {LEVEL_LABELS[quickVerdict.level]} · {quickVerdict.score}%
                      </span>
                    </div>
                    <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
                      {quickVerdict.totalLatencyMs.toFixed(1)}ms
                    </span>
                  </div>
                  <div className="truncate text-2xs text-oc-text dark:text-oc-dark-text">
                    {quickVerdict.topReasons[0]}
                  </div>
                  <div className="flex items-center justify-between pt-0.5 text-2xs text-oc-muted dark:text-oc-dark-muted">
                    <span>{actionLabel(quickVerdict.action)}</span>
                    <button
                      type="button"
                      onClick={() => onInspectUrlInScanner(quickVerdict.url)}
                      className="text-oc-accent dark:text-oc-dark-accent hover:underline"
                    >
                      Inspect
                    </button>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Card 2: Offline Pipeline */}
          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-3.5 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone={readyModelsCount === 2 ? 'done' : 'attention'} size="sm" />
                <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                  Pipeline
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onOpenView('models')}
                className="text-2xs text-oc-accent dark:text-oc-dark-accent hover:underline"
              >
                Models &rarr;
              </button>
            </div>

            <div className="flex flex-1 flex-col justify-between divide-y divide-oc-borderSubtle dark:divide-oc-dark-borderSubtle">
              <div className="divide-y divide-oc-borderSubtle dark:divide-oc-dark-borderSubtle text-xs">
                <div className="flex items-center justify-between gap-2 px-3.5 py-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <StatusDot tone="done" size="sm" />
                    <span className="font-medium text-oc-text dark:text-oc-dark-text">
                      Rules &amp; Code
                    </span>
                  </div>
                  <span className="shrink-0 text-2xs text-oc-done dark:text-oc-dark-done">on</span>
                </div>

                <div className="flex items-center justify-between gap-2 px-3.5 py-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <StatusDot tone={modelStateToTone(snapshot.models.text.state)} size="sm" />
                    <span className="font-medium text-oc-text dark:text-oc-dark-text">Text AI</span>
                    <span className="text-2xs text-oc-muted dark:text-oc-dark-muted">
                      {modelStateLabel(snapshot.models.text.state)}
                    </span>
                  </div>
                  <input
                    type="checkbox"
                    aria-label="Enable offline text model"
                    checked={snapshot.settings.enableTextModel}
                    onChange={(e) => onToggleTextModel(e.target.checked)}
                    className="shrink-0 cursor-pointer"
                  />
                </div>

                <div className="flex items-center justify-between gap-2 px-3.5 py-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <StatusDot tone={modelStateToTone(snapshot.models.vision.state)} size="sm" />
                    <span className="font-medium text-oc-text dark:text-oc-dark-text">
                      Vision AI
                    </span>
                    <span className="text-2xs text-oc-muted dark:text-oc-dark-muted">
                      {modelStateLabel(snapshot.models.vision.state)}
                    </span>
                  </div>
                  <input
                    type="checkbox"
                    aria-label="Enable offline vision model"
                    checked={snapshot.settings.enableVisionModel}
                    onChange={(e) => onToggleVisionModel(e.target.checked)}
                    className="shrink-0 cursor-pointer"
                  />
                </div>
              </div>

              <div className="px-3.5 py-2.5 space-y-2">
                <div className="flex items-center justify-between text-2xs">
                  <span className="uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Block cutoff
                  </span>
                  <span className="font-semibold tabular-nums text-oc-text dark:text-oc-dark-text">
                    &ge; {snapshot.settings.blockThreshold}%
                  </span>
                </div>
                <input
                  type="range"
                  min={35}
                  max={90}
                  step={5}
                  value={snapshot.settings.blockThreshold}
                  onChange={(e) => onUpdateThreshold(Number(e.target.value))}
                  className="w-full accent-oc-borderActive dark:accent-oc-dark-borderActive"
                />
                <div className="flex items-center justify-between gap-1 text-2xs">
                  {[
                    { label: '50%', value: 50 },
                    { label: '65%', value: 65 },
                    { label: '80%', value: 80 },
                  ].map((preset) => (
                    <button
                      key={preset.value}
                      type="button"
                      onClick={() => onUpdateThreshold(preset.value)}
                      className={`flex-1 rounded-sm border px-1.5 py-0.5 transition-colors ${
                        snapshot.settings.blockThreshold === preset.value
                          ? 'border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element text-oc-text dark:text-oc-dark-text'
                          : 'border-oc-borderSubtle dark:border-oc-dark-borderSubtle text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text'
                      }`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </section>

          {/* Card 3: Local Model Storage */}
          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-3.5 py-2">
              <div className="flex items-center gap-2">
                <StatusDot
                  tone={modelsBusy ? 'running' : readyModelsCount === 2 ? 'done' : 'attention'}
                  size="sm"
                />
                <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                  Model Storage
                </h3>
              </div>
              <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
                {formatMegabytes(totalDownloaded)} / {formatMegabytes(totalExpected)}
              </span>
            </div>

            <div className="flex flex-1 flex-col justify-between gap-3 p-3.5 text-xs">
              <dl className="grid grid-cols-2 gap-2">
                <div className="min-w-0">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Source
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
                    Runtime
                  </dt>
                  <dd className="mt-0.5 text-oc-done dark:text-oc-dark-done">In-browser WASM</dd>
                </div>
              </dl>

              <div className="space-y-1">
                <div className="flex items-center justify-between text-2xs text-oc-muted dark:text-oc-dark-muted">
                  <span>{readyModelsCount}/2 ready</span>
                  <span className="tabular-nums">{totalPct}%</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-sm bg-oc-element dark:bg-oc-dark-element">
                  <div
                    className={`h-full transition-all duration-150 ${
                      readyModelsCount === 2
                        ? 'bg-oc-done dark:bg-oc-dark-done'
                        : modelsBusy
                          ? 'bg-oc-running dark:bg-oc-dark-running'
                          : 'bg-oc-attention dark:bg-oc-dark-attention'
                    }`}
                    style={{ width: `${totalPct}%` }}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                {modelsBusy ? (
                  <button
                    type="button"
                    onClick={onCancelDownload}
                    className="rounded-sm border border-oc-error dark:border-oc-dark-error bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-1.5 text-xs font-medium text-oc-error dark:text-oc-dark-error"
                  >
                    Cancel
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onDownloadModels}
                    className="rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-2.5 py-1.5 text-xs font-medium text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover"
                  >
                    {readyModelsCount === 2 ? 'Verify' : 'Download'}
                  </button>
                )}
                <button
                  type="button"
                  disabled={modelsBusy}
                  onClick={onChooseLocalFolder}
                  className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text disabled:opacity-40"
                >
                  Choose folder
                </button>
              </div>
            </div>
          </section>
        </div>

        {/* Bottom 2-Column Split: Flagged Threats + Rules */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <section className="lg:col-span-2 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-3.5 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone={flaggedEntries.length > 0 ? 'error' : 'done'} size="sm" />
                <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                  {flaggedEntries.length > 0 ? 'Flagged' : 'Recent'}
                </h3>
                <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
                  {snapshot.history.length}
                </span>
              </div>
              <button
                type="button"
                onClick={() => onOpenView('activity')}
                className="text-2xs text-oc-accent dark:text-oc-dark-accent hover:underline"
              >
                Activity &rarr;
              </button>
            </div>

            {recentEntries.length === 0 ? (
              <div className="p-4 text-xs text-oc-muted dark:text-oc-dark-muted">
                No detections yet.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-2.5 p-3.5 sm:grid-cols-2">
                {recentEntries.map((entry) => {
                  const tone = levelToTone(entry.level);
                  return (
                    <div
                      key={entry.id}
                      role="button"
                      tabIndex={0}
                      onClick={() => onOpenActivityEntry(entry)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onOpenActivityEntry(entry);
                        }
                      }}
                      className="flex flex-col justify-between gap-2 rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg p-3 text-left transition-colors hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive cursor-pointer"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <StatusDot tone={tone} size="sm" />
                            <span className="truncate text-xs font-medium text-oc-text dark:text-oc-dark-text">
                              {entry.hostname || entry.urlDisplay}
                            </span>
                          </div>
                          <span
                            className={`shrink-0 rounded-sm px-1.5 py-0.5 text-2xs tabular-nums ${
                              entry.level === 'scam'
                                ? 'bg-oc-errorBg dark:bg-oc-dark-errorBg text-oc-error dark:text-oc-dark-error'
                                : entry.level === 'suspicious'
                                  ? 'bg-oc-attentionBg dark:bg-oc-dark-attentionBg text-oc-attention dark:text-oc-dark-attention'
                                  : 'bg-oc-element dark:bg-oc-dark-element text-oc-subtle dark:text-oc-dark-subtle'
                            }`}
                          >
                            {entry.score}%
                          </span>
                        </div>
                        <p className="truncate text-2xs text-oc-subtle dark:text-oc-dark-subtle">
                          {entry.topReason}
                        </p>
                      </div>

                      <div className="flex items-center justify-between text-2xs text-oc-muted dark:text-oc-dark-muted">
                        <span>
                          {entry.targetKind} · {actionLabel(entry.action)}
                        </span>
                        <span className="tabular-nums">
                          {formatRelativeTime(entry.scannedAt, nowMs)}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-3.5 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone="done" size="sm" />
                <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                  Rules
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onOpenView('rules')}
                className="text-2xs text-oc-accent dark:text-oc-dark-accent hover:underline"
              >
                Manage &rarr;
              </button>
            </div>

            <div className="flex flex-1 flex-col justify-between gap-3 p-3.5 text-xs">
              <dl className="grid grid-cols-2 gap-2">
                <div className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-2">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Trusted
                  </dt>
                  <dd className="mt-0.5 text-base font-semibold tabular-nums text-oc-done dark:text-oc-dark-done">
                    {snapshot.settings.allowlist.length}
                  </dd>
                </div>
                <div className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-2">
                  <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
                    Blocked
                  </dt>
                  <dd className="mt-0.5 text-base font-semibold tabular-nums text-oc-error dark:text-oc-dark-error">
                    {snapshot.settings.blocklist.length}
                  </dd>
                </div>
              </dl>

              <div className="flex flex-wrap gap-1.5">
                {snapshot.settings.allowlist.slice(0, 4).map((d) => (
                  <span
                    key={`a-${d}`}
                    className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-doneBg dark:bg-oc-dark-doneBg px-1.5 py-0.5 text-2xs text-oc-done dark:text-oc-dark-done"
                  >
                    + {d}
                  </span>
                ))}
                {snapshot.settings.blocklist.slice(0, 4).map((d) => (
                  <span
                    key={`b-${d}`}
                    className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-errorBg dark:bg-oc-dark-errorBg px-1.5 py-0.5 text-2xs text-oc-error dark:text-oc-dark-error"
                  >
                    &times; {d}
                  </span>
                ))}
                {snapshot.settings.allowlist.length === 0 &&
                  snapshot.settings.blocklist.length === 0 && (
                    <span className="text-2xs text-oc-muted dark:text-oc-dark-muted">None</span>
                  )}
              </div>

              <form onSubmit={handleQuickTrust} className="flex gap-1.5">
                <input
                  type="text"
                  value={trustInput}
                  onChange={(e) => setTrustInput(e.target.value)}
                  placeholder="mybank.com"
                  aria-label="Trust a domain"
                  className="min-w-0 flex-1 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2 py-1 text-2xs text-oc-text dark:text-oc-dark-text placeholder:text-oc-muted dark:placeholder:text-oc-dark-muted focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!trustInput.trim()}
                  className="shrink-0 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-element dark:bg-oc-dark-element px-2 py-1 text-2xs text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive disabled:opacity-40"
                >
                  Trust
                </button>
              </form>
            </div>
          </section>
        </div>
      </div>
    </main>
  );
}
