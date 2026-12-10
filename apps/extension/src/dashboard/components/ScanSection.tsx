import type { ScanHistoryEntry, VerdictLevel } from '@scam-shield/protocol';
import { LEVEL_LABELS } from '../format.js';
import { ScanRow } from './ScanRow.js';
import { StatusDot, levelToTone, toneTextClass } from './StatusDot.js';

interface ScanSectionProps {
  level: VerdictLevel;
  entries: readonly ScanHistoryEntry[];
  collapsed: boolean;
  selectedId: string | null;
  copiedId: string | null;
  nowMs: number;
  onToggleCollapse: (level: VerdictLevel) => void;
  onSelect: (id: string) => void;
  onCopyUrl: (entry: ScanHistoryEntry) => void;
  onTrustDomain: (hostname: string) => void;
  onBlockDomain: (hostname: string) => void;
}

export function ScanSection({
  level,
  entries,
  collapsed,
  selectedId,
  copiedId,
  nowMs,
  onToggleCollapse,
  onSelect,
  onCopyUrl,
  onTrustDomain,
  onBlockDomain,
}: ScanSectionProps) {
  const tone = levelToTone(level);

  return (
    <section aria-label={LEVEL_LABELS[level]}>
      <button
        type="button"
        onClick={() => onToggleCollapse(level)}
        className="sticky top-0 z-10 flex w-full items-center justify-between border-b border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-4 py-1.5 text-left"
      >
        <div className="flex items-center gap-2">
          <StatusDot tone={tone} size="sm" />
          <h2 className={`text-2xs font-semibold uppercase tracking-wider ${toneTextClass(tone)}`}>
            {LEVEL_LABELS[level]}
          </h2>
          <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
            {entries.length}
          </span>
        </div>
        <span className="text-2xs text-oc-muted dark:text-oc-dark-muted">
          {collapsed ? '+' : '−'}
        </span>
      </button>

      {!collapsed &&
        entries.map((entry) => (
          <ScanRow
            key={entry.id}
            entry={entry}
            isSelected={selectedId === entry.id}
            copiedId={copiedId}
            nowMs={nowMs}
            onSelect={onSelect}
            onCopyUrl={onCopyUrl}
            onTrustDomain={onTrustDomain}
            onBlockDomain={onBlockDomain}
          />
        ))}
    </section>
  );
}
