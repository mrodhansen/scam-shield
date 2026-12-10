import type { MouseEvent } from 'react';
import type { ScanHistoryEntry } from '@scam-shield/protocol';
import { actionLabel, formatRelativeTime } from '../format.js';
import { StatusDot, levelToTone, toneTextClass } from './StatusDot.js';

interface ScanRowProps {
  entry: ScanHistoryEntry;
  isSelected: boolean;
  copiedId: string | null;
  nowMs: number;
  onSelect: (id: string) => void;
  onCopyUrl: (entry: ScanHistoryEntry) => void;
  onTrustDomain: (hostname: string) => void;
  onBlockDomain: (hostname: string) => void;
}

export function ScanRow({
  entry,
  isSelected,
  copiedId,
  nowMs,
  onSelect,
  onCopyUrl,
  onTrustDomain,
  onBlockDomain,
}: ScanRowProps) {
  const tone = levelToTone(entry.level);
  const isCopied = copiedId === entry.id;
  const hasRealHost = Boolean(entry.hostname && entry.hostname !== 'unknown');

  const stopAndRun = (e: MouseEvent, fn: () => void) => {
    e.stopPropagation();
    fn();
  };

  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => onSelect(entry.id)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(entry.id);
        }
      }}
      className={`group flex items-center justify-between gap-3 border-b border-oc-borderSubtle dark:border-oc-dark-borderSubtle px-4 py-2 text-left transition-colors cursor-pointer ${
        isSelected
          ? 'bg-oc-element dark:bg-oc-dark-element border-l-2 border-l-oc-borderActive dark:border-l-oc-dark-borderActive pl-3.5'
          : 'hover:bg-oc-hover dark:hover:bg-oc-dark-hover'
      }`}
    >
      <div className="flex min-w-0 flex-1 items-center gap-3">
        <StatusDot tone={tone} size="sm" />

        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 min-w-0">
            <span className="truncate text-sm font-medium text-oc-text dark:text-oc-dark-text">
              {entry.hostname || entry.urlDisplay}
            </span>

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

            <span className="shrink-0 rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle">
              {entry.targetKind}
            </span>

            {entry.action !== 'allow' && (
              <span className="hidden xl:inline shrink-0 text-2xs text-oc-muted dark:text-oc-dark-muted">
                {actionLabel(entry.action)}
              </span>
            )}

            {entry.degraded && (
              <span className="shrink-0 rounded-sm bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-1.5 py-0.5 text-2xs text-oc-attention dark:text-oc-dark-attention">
                rules only
              </span>
            )}
          </div>

          <div
            className={`mt-0.5 truncate text-xs ${
              entry.level === 'safe'
                ? 'text-oc-muted dark:text-oc-dark-muted'
                : toneTextClass(tone)
            }`}
          >
            {entry.topReason}
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
        <div
          className={`flex items-center gap-1 ${
            isSelected
              ? 'opacity-100'
              : 'opacity-0 group-hover:opacity-100 focus-within:opacity-100'
          } transition-opacity`}
        >
          <button
            type="button"
            onClick={(e) => stopAndRun(e, () => onCopyUrl(entry))}
            className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text"
          >
            {isCopied ? 'Copied' : 'Copy'}
          </button>

          {hasRealHost && (
            <>
              <button
                type="button"
                onClick={(e) => stopAndRun(e, () => onTrustDomain(entry.hostname))}
                className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-1.5 py-0.5 text-2xs text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive"
              >
                Trust
              </button>
              <button
                type="button"
                onClick={(e) => stopAndRun(e, () => onBlockDomain(entry.hostname))}
                className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-1.5 py-0.5 text-2xs text-oc-error dark:text-oc-dark-error hover:border-oc-error dark:hover:border-oc-dark-error"
              >
                Block
              </button>
            </>
          )}
        </div>

        <span className="hidden sm:inline w-12 text-right text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
          {entry.totalLatencyMs.toFixed(0)}ms
        </span>

        <span className="w-8 text-right text-xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
          {formatRelativeTime(entry.scannedAt, nowMs)}
        </span>
      </div>
    </div>
  );
}
