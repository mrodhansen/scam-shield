import { useEffect, useMemo, useRef, useState } from 'react';
import type { ScanHistoryEntry, VerdictLevel } from '@scam-shield/protocol';
import { LEVEL_LABELS, LEVEL_ORDER } from '../format.js';
import type { ViewId } from './HeaderBar.js';
import { ScanDetailPanel } from './ScanDetailPanel.js';
import { ScanSection } from './ScanSection.js';
import { StatusDot, levelToTone, type DotTone } from './StatusDot.js';

export type ActivityFilter = 'all' | VerdictLevel;

interface ActivityViewProps {
  history: readonly ScanHistoryEntry[];
  selectedId: string | null;
  copiedId: string | null;
  nowMs: number;
  onSelectId: (id: string | null) => void;
  onCopyUrl: (entry: ScanHistoryEntry) => void;
  onTrustDomain: (hostname: string) => void;
  onBlockDomain: (hostname: string) => void;
  onInspectInScanner: (entry: ScanHistoryEntry) => void;
  onClearHistory: () => void;
  onOpenView: (view: ViewId) => void;
}

function matchesQuery(entry: ScanHistoryEntry, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return (
    entry.hostname.toLowerCase().includes(q) ||
    entry.urlDisplay.toLowerCase().includes(q) ||
    entry.topReason.toLowerCase().includes(q) ||
    entry.targetKind.toLowerCase().includes(q) ||
    entry.action.toLowerCase().includes(q)
  );
}

export function ActivityView({
  history,
  selectedId,
  copiedId,
  nowMs,
  onSelectId,
  onCopyUrl,
  onTrustDomain,
  onBlockDomain,
  onInspectInScanner,
  onClearHistory,
  onOpenView,
}: ActivityViewProps) {
  const [activeFilter, setActiveFilter] = useState<ActivityFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [collapsedSections, setCollapsedSections] = useState<Record<VerdictLevel, boolean>>({
    scam: false,
    suspicious: false,
    safe: false,
  });
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const counts = useMemo<Record<VerdictLevel, number>>(() => {
    const next: Record<VerdictLevel, number> = { scam: 0, suspicious: 0, safe: 0 };
    for (const entry of history) {
      next[entry.level] += 1;
    }
    return next;
  }, [history]);

  const groupedHistory = useMemo(() => {
    const groups: Record<VerdictLevel, ScanHistoryEntry[]> = {
      scam: [],
      suspicious: [],
      safe: [],
    };
    for (const entry of history) {
      if (activeFilter !== 'all' && entry.level !== activeFilter) continue;
      if (!matchesQuery(entry, searchQuery)) continue;
      groups[entry.level].push(entry);
    }
    return groups;
  }, [history, activeFilter, searchQuery]);

  const visibleLevels = useMemo(() => {
    if (activeFilter !== 'all') return [activeFilter];
    return LEVEL_ORDER.filter((lvl) => groupedHistory[lvl].length > 0);
  }, [activeFilter, groupedHistory]);

  const flatVisible = useMemo(() => {
    const list: ScanHistoryEntry[] = [];
    for (const lvl of visibleLevels) {
      if (activeFilter === 'all' && collapsedSections[lvl]) continue;
      list.push(...groupedHistory[lvl]);
    }
    return list;
  }, [visibleLevels, activeFilter, collapsedSections, groupedHistory]);

  const selectedEntry = useMemo(() => {
    if (!selectedId) return null;
    return history.find((entry) => entry.id === selectedId) ?? null;
  }, [history, selectedId]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target;
      const isInputFocused =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target instanceof HTMLElement && target.isContentEditable);

      if (event.key === 'Escape') {
        if (isInputFocused && target instanceof HTMLElement) {
          target.blur();
          if (searchQuery) setSearchQuery('');
          return;
        }
        if (selectedId !== null) {
          onSelectId(null);
          return;
        }
        if (searchQuery) setSearchQuery('');
        return;
      }

      if (isInputFocused || event.metaKey || event.ctrlKey || event.altKey) return;

      if (event.key === '/') {
        event.preventDefault();
        searchInputRef.current?.focus();
        return;
      }

      if (event.key === 'j' || event.key === 'ArrowDown') {
        if (flatVisible.length === 0) return;
        event.preventDefault();
        const idx = flatVisible.findIndex((e) => e.id === selectedId);
        const next = flatVisible[Math.min(idx + 1, flatVisible.length - 1)];
        if (next) onSelectId(next.id);
        return;
      }

      if (event.key === 'k' || event.key === 'ArrowUp') {
        if (flatVisible.length === 0) return;
        event.preventDefault();
        const idx = flatVisible.findIndex((e) => e.id === selectedId);
        const next = flatVisible[idx <= 0 ? 0 : idx - 1];
        if (next) onSelectId(next.id);
        return;
      }

      if (event.key === 'c' && selectedEntry) {
        event.preventDefault();
        onCopyUrl(selectedEntry);
        return;
      }

      if (
        event.key === 't' &&
        selectedEntry &&
        selectedEntry.hostname &&
        selectedEntry.hostname !== 'unknown'
      ) {
        event.preventDefault();
        onTrustDomain(selectedEntry.hostname);
        return;
      }

      if (
        event.key === 'b' &&
        selectedEntry &&
        selectedEntry.hostname &&
        selectedEntry.hostname !== 'unknown'
      ) {
        event.preventDefault();
        onBlockDomain(selectedEntry.hostname);
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    flatVisible,
    selectedId,
    selectedEntry,
    searchQuery,
    onSelectId,
    onCopyUrl,
    onTrustDomain,
    onBlockDomain,
  ]);

  const filterButtons: readonly {
    id: ActivityFilter;
    label: string;
    count: number;
    tone?: DotTone;
  }[] = [
    { id: 'all', label: 'All', count: history.length },
    ...LEVEL_ORDER.map((lvl) => ({
      id: lvl as ActivityFilter,
      label: LEVEL_LABELS[lvl],
      count: counts[lvl],
      tone: levelToTone(lvl),
    })),
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-4 py-2">
        <div className="flex items-center gap-1 overflow-x-auto">
          {filterButtons.map((btn) => {
            const isSelected = activeFilter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                onClick={() => setActiveFilter(btn.id)}
                className={`flex items-center gap-1.5 rounded-sm px-2 py-1 text-xs transition-colors ${
                  isSelected
                    ? 'bg-oc-element dark:bg-oc-dark-element text-oc-text dark:text-oc-dark-text font-medium'
                    : 'text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text'
                }`}
              >
                {btn.tone && <StatusDot tone={btn.tone} size="sm" />}
                <span>{btn.label}</span>
                <span className="tabular-nums text-2xs text-oc-subtle dark:text-oc-dark-subtle">
                  {btn.count}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative flex items-center">
            <input
              ref={searchInputRef}
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter activity..."
              aria-label="Filter scan activity"
              className="w-44 sm:w-56 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-2.5 py-1 pr-6 text-xs text-oc-text dark:text-oc-dark-text placeholder:text-oc-muted dark:placeholder:text-oc-dark-muted focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive focus:outline-none"
            />
            {searchQuery ? (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear filter"
                className="absolute right-1.5 px-1 text-xs text-oc-muted hover:text-oc-text dark:text-oc-dark-muted dark:hover:text-oc-dark-text"
              >
                ×
              </button>
            ) : (
              <span className="pointer-events-none absolute right-1.5 rounded-sm border border-oc-border dark:border-oc-dark-border px-1 text-2xs text-oc-muted dark:text-oc-dark-muted">
                /
              </span>
            )}
          </div>

          {history.length > 0 && (
            <button
              type="button"
              onClick={() => {
                onSelectId(null);
                onClearHistory();
              }}
              className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-2 py-1 text-2xs text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text"
            >
              Clear log
            </button>
          )}
        </div>
      </div>

      <div className="flex min-h-0 flex-1 overflow-hidden">
        <main
          className={`min-w-0 flex-1 overflow-y-auto ${
            selectedEntry ? 'hidden lg:block' : 'block'
          }`}
        >
          {visibleLevels.length === 0 ? (
            <div className="p-6 text-xs text-oc-muted dark:text-oc-dark-muted space-y-3">
              <div>{history.length === 0 ? 'No scans yet.' : 'No matches.'}</div>
              {history.length === 0 && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenView('scanner')}
                    className="rounded-sm border border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element px-2.5 py-1 text-xs font-medium text-oc-text dark:text-oc-dark-text"
                  >
                    Open Scanner
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenView('overview')}
                    className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel px-2.5 py-1 text-xs text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text"
                  >
                    Overview
                  </button>
                </div>
              )}
            </div>
          ) : (
            visibleLevels.map((level) => (
              <ScanSection
                key={level}
                level={level}
                entries={groupedHistory[level]}
                collapsed={activeFilter === 'all' && collapsedSections[level]}
                selectedId={selectedId}
                copiedId={copiedId}
                nowMs={nowMs}
                onToggleCollapse={(lvl) =>
                  setCollapsedSections((prev) => ({ ...prev, [lvl]: !prev[lvl] }))
                }
                onSelect={(id) => onSelectId(selectedId === id ? null : id)}
                onCopyUrl={onCopyUrl}
                onTrustDomain={onTrustDomain}
                onBlockDomain={onBlockDomain}
              />
            ))
          )}
        </main>

        {selectedEntry && (
          <ScanDetailPanel
            entry={selectedEntry}
            copiedId={copiedId}
            nowMs={nowMs}
            onClose={() => onSelectId(null)}
            onCopyUrl={onCopyUrl}
            onTrustDomain={onTrustDomain}
            onBlockDomain={onBlockDomain}
            onInspectInScanner={onInspectInScanner}
          />
        )}
      </div>
    </div>
  );
}
