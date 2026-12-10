import type { ScanHistoryEntry } from '@scam-shield/protocol';
import {
  LEVEL_LABELS,
  actionLabel,
  formatLocalDateTime,
  formatRelativeTime,
} from '../format.js';
import { StatusDot, levelToTone, toneTextClass } from './StatusDot.js';

interface ScanDetailPanelProps {
  entry: ScanHistoryEntry;
  copiedId: string | null;
  nowMs: number;
  onClose: () => void;
  onCopyUrl: (entry: ScanHistoryEntry) => void;
  onTrustDomain: (hostname: string) => void;
  onBlockDomain: (hostname: string) => void;
  onInspectInScanner: (entry: ScanHistoryEntry) => void;
}

export function ScanDetailPanel({
  entry,
  copiedId,
  nowMs,
  onClose,
  onCopyUrl,
  onTrustDomain,
  onBlockDomain,
  onInspectInScanner,
}: ScanDetailPanelProps) {
  const tone = levelToTone(entry.level);
  const isCopied = copiedId === entry.id;
  const hasRealHost = Boolean(entry.hostname && entry.hostname !== 'unknown');

  return (
    <aside
      aria-label={entry.hostname || entry.urlDisplay}
      className="flex h-full w-full lg:w-detail shrink-0 flex-col border-l border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel overflow-hidden"
    >
      <div className="flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <StatusDot tone={tone} size="md" />
          <span className={`text-xs font-semibold uppercase tracking-wider ${toneTextClass(tone)}`}>
            {LEVEL_LABELS[entry.level]}
          </span>
          <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs tabular-nums text-oc-text dark:text-oc-dark-text">
            {entry.score}%
          </span>
          <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle">
            {entry.targetKind}
          </span>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Close"
          className="rounded-sm px-1.5 py-0.5 text-sm text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text"
        >
          ×
        </button>
      </div>

      <div className="flex-1 overflow-y-auto">
        <div className="border-b border-oc-border dark:border-oc-dark-border px-4 py-3">
          <h2 className="text-base font-semibold text-oc-text dark:text-oc-dark-text break-all">
            {entry.hostname || entry.urlDisplay}
          </h2>
          <p className="mt-1 break-all text-xs text-oc-subtle dark:text-oc-dark-subtle">
            {entry.urlDisplay}
          </p>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onInspectInScanner(entry)}
              className="rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-2.5 py-1 text-xs font-medium text-oc-text dark:text-oc-dark-text hover:bg-oc-hover dark:hover:bg-oc-dark-hover transition-colors"
            >
              Inspect in Scanner
            </button>

            <button
              type="button"
              onClick={() => onCopyUrl(entry)}
              className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1 text-xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text transition-colors"
            >
              {isCopied ? 'Copied' : 'Copy URL'}
            </button>

            {hasRealHost && (
              <>
                <button
                  type="button"
                  onClick={() => onTrustDomain(entry.hostname)}
                  className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1 text-xs text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive transition-colors"
                >
                  Trust
                </button>
                <button
                  type="button"
                  onClick={() => onBlockDomain(entry.hostname)}
                  className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1 text-xs text-oc-error dark:text-oc-dark-error hover:border-oc-error dark:hover:border-oc-dark-error transition-colors"
                >
                  Block
                </button>
              </>
            )}
          </div>
        </div>

        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-3 text-xs">
          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Scan ID
            </dt>
            <dd className="mt-0.5 truncate tabular-nums text-oc-text dark:text-oc-dark-text">
              {entry.id.slice(0, 8)}
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Scanned
            </dt>
            <dd className="mt-0.5 truncate tabular-nums text-oc-text dark:text-oc-dark-text">
              {formatLocalDateTime(entry.scannedAt)} ({formatRelativeTime(entry.scannedAt, nowMs)})
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Action
            </dt>
            <dd className="mt-0.5 truncate text-oc-text dark:text-oc-dark-text">
              {actionLabel(entry.action)}
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Latency
            </dt>
            <dd className="mt-0.5 tabular-nums text-oc-text dark:text-oc-dark-text">
              {entry.totalLatencyMs.toFixed(1)} ms
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Target
            </dt>
            <dd className="mt-0.5 text-oc-text dark:text-oc-dark-text">{entry.targetKind}</dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Pipeline
            </dt>
            <dd
              className={`mt-0.5 ${
                entry.degraded
                  ? 'text-oc-attention dark:text-oc-dark-attention'
                  : 'text-oc-done dark:text-oc-dark-done'
              }`}
            >
              {entry.degraded ? 'rules only' : 'full offline'}
            </dd>
          </div>
        </dl>

        <div
          className={`border-b border-oc-border dark:border-oc-dark-border px-4 py-3 ${
            entry.level === 'scam'
              ? 'bg-oc-errorBg dark:bg-oc-dark-errorBg'
              : entry.level === 'suspicious'
                ? 'bg-oc-attentionBg dark:bg-oc-dark-attentionBg'
                : ''
          }`}
        >
          <h3
            className={`text-2xs font-semibold uppercase tracking-wider ${
              entry.level === 'safe'
                ? 'text-oc-muted dark:text-oc-dark-muted'
                : toneTextClass(tone)
            }`}
          >
            Primary Finding
          </h3>
          <p className="mt-1.5 break-words text-xs text-oc-text dark:text-oc-dark-text">
            {entry.topReason}
          </p>
        </div>

        <div className="px-4 py-2.5 text-2xs text-oc-muted dark:text-oc-dark-muted">
          j/k · / · c · t · b · Esc
        </div>
      </div>
    </aside>
  );
}
