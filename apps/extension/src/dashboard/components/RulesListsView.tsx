import { useState, type FormEvent } from 'react';
import type { DashboardSnapshot } from '../../messages.js';
import { StatusDot } from './StatusDot.js';

interface RulesListsViewProps {
  snapshot: DashboardSnapshot;
  onUpdateThreshold: (blockThreshold: number) => void;
  onAddAllowlist: (domain: string) => void;
  onRemoveAllowlist: (domain: string) => void;
  onAddBlocklist: (domain: string) => void;
  onRemoveBlocklist: (domain: string) => void;
}

const PROTECTION_MODULES = [
  'URL & Free-Host Spoofing',
  'Button vs Destination',
  'Hidden Code & ClickFix',
  'Stealth DOM & Clickjack',
  'Webmail Spoofing',
  'Visual Scareware & Logins',
] as const;

export function RulesListsView({
  snapshot,
  onUpdateThreshold,
  onAddAllowlist,
  onRemoveAllowlist,
  onAddBlocklist,
  onRemoveBlocklist,
}: RulesListsViewProps) {
  const [allowInput, setAllowInput] = useState('');
  const [blockInput, setBlockInput] = useState('');

  function handleAllowSubmit(e: FormEvent) {
    e.preventDefault();
    const val = allowInput.trim();
    if (!val) return;
    onAddAllowlist(val);
    setAllowInput('');
  }

  function handleBlockSubmit(e: FormEvent) {
    e.preventDefault();
    const val = blockInput.trim();
    if (!val) return;
    onAddBlocklist(val);
    setBlockInput('');
  }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto p-4">
      <div className="mx-auto max-w-6xl space-y-4">
        {/* Threshold Control */}
        <section className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2">
            <div className="flex items-center gap-2">
              <StatusDot tone="running" size="sm" />
              <h2 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                Block Cutoff
              </h2>
            </div>
            <div className="flex items-center gap-1.5 text-2xs">
              {[
                { label: '50%', value: 50 },
                { label: '65%', value: 65 },
                { label: '80%', value: 80 },
              ].map((preset) => (
                <button
                  key={preset.value}
                  type="button"
                  onClick={() => onUpdateThreshold(preset.value)}
                  className={`rounded-sm border px-2 py-0.5 transition-colors ${
                    snapshot.settings.blockThreshold === preset.value
                      ? 'border-oc-borderActive dark:border-oc-dark-borderActive bg-oc-element dark:bg-oc-dark-element text-oc-text dark:text-oc-dark-text'
                      : 'border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 p-4 lg:grid-cols-3 lg:items-center">
            <div className="lg:col-span-2 flex items-center gap-3">
              <input
                type="range"
                min={35}
                max={90}
                step={5}
                aria-label="Block score cutoff"
                value={snapshot.settings.blockThreshold}
                onChange={(e) => onUpdateThreshold(Number(e.target.value))}
                className="flex-1 accent-oc-borderActive dark:accent-oc-dark-borderActive"
              />
              <span className="w-14 text-right text-sm font-semibold tabular-nums text-oc-accent dark:text-oc-dark-accent">
                &ge; {snapshot.settings.blockThreshold}%
              </span>
            </div>

            <dl className="grid grid-cols-3 gap-2 rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg p-2.5 text-center text-2xs">
              <div>
                <dt className="uppercase tracking-wider text-oc-done dark:text-oc-dark-done">Safe</dt>
                <dd className="mt-0.5 tabular-nums text-oc-text dark:text-oc-dark-text">
                  &lt; {snapshot.settings.warnThreshold}%
                </dd>
              </div>
              <div>
                <dt className="uppercase tracking-wider text-oc-attention dark:text-oc-dark-attention">
                  Warn
                </dt>
                <dd className="mt-0.5 tabular-nums text-oc-text dark:text-oc-dark-text">
                  {snapshot.settings.warnThreshold}–{snapshot.settings.blockThreshold - 1}%
                </dd>
              </div>
              <div>
                <dt className="uppercase tracking-wider text-oc-error dark:text-oc-dark-error">
                  Block
                </dt>
                <dd className="mt-0.5 tabular-nums text-oc-text dark:text-oc-dark-text">
                  &ge; {snapshot.settings.blockThreshold}%
                </dd>
              </div>
            </dl>
          </div>
        </section>

        {/* 2-Column Domain Overrides */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone="done" size="sm" />
                <h2 className="text-2xs font-semibold uppercase tracking-wider text-oc-done dark:text-oc-dark-done">
                  Trusted
                </h2>
                <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
                  {snapshot.settings.allowlist.length}
                </span>
              </div>
            </div>

            <div className="flex flex-1 flex-col gap-3 p-4">
              <form onSubmit={handleAllowSubmit} className="flex gap-2">
                <input
                  type="text"
                  value={allowInput}
                  onChange={(e) => setAllowInput(e.target.value)}
                  placeholder="mybank.com"
                  aria-label="Add trusted domain"
                  className="min-w-0 flex-1 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-text dark:text-oc-dark-text placeholder:text-oc-muted dark:placeholder:text-oc-dark-muted focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!allowInput.trim()}
                  className="shrink-0 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-element dark:bg-oc-dark-element px-3 py-1.5 text-xs font-medium text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive disabled:opacity-40"
                >
                  Trust
                </button>
              </form>

              {snapshot.settings.allowlist.length === 0 ? (
                <div className="text-xs text-oc-muted dark:text-oc-dark-muted">—</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {snapshot.settings.allowlist.map((domain) => (
                    <div
                      key={domain}
                      className="inline-flex items-center gap-2 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-doneBg dark:bg-oc-dark-doneBg px-2.5 py-1 text-xs text-oc-done dark:text-oc-dark-done"
                    >
                      <span>{domain}</span>
                      <button
                        type="button"
                        onClick={() => onRemoveAllowlist(domain)}
                        aria-label={`Remove ${domain}`}
                        className="text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-error dark:hover:text-oc-dark-error"
                      >
                        ×
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>

          <section className="flex flex-col rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
            <div className="flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2">
              <div className="flex items-center gap-2">
                <StatusDot tone="error" size="sm" />
                <h2 className="text-2xs font-semibold uppercase tracking-wider text-oc-error dark:text-oc-dark-error">
                  Blocked
                </h2>
                <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
                  {snapshot.settings.blocklist.length}
                </span>
              </div>
            </div>

            <div className="flex flex-1 flex-col gap-3 p-4">
              <form onSubmit={handleBlockSubmit} className="flex gap-2">
                <input
                  type="text"
                  value={blockInput}
                  onChange={(e) => setBlockInput(e.target.value)}
                  placeholder="known-scam.xyz"
                  aria-label="Add blocked domain"
                  className="min-w-0 flex-1 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-1.5 text-xs text-oc-text dark:text-oc-dark-text placeholder:text-oc-muted dark:placeholder:text-oc-dark-muted focus:border-oc-borderActive dark:focus:border-oc-dark-borderActive focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!blockInput.trim()}
                  className="shrink-0 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-element dark:bg-oc-dark-element px-3 py-1.5 text-xs font-medium text-oc-error dark:text-oc-dark-error hover:border-oc-error dark:hover:border-oc-dark-error disabled:opacity-40"
                >
                  Block
                </button>
              </form>

              {snapshot.settings.blocklist.length === 0 ? (
                <div className="text-xs text-oc-muted dark:text-oc-dark-muted">—</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {snapshot.settings.blocklist.map((domain) => (
                    <div
                      key={domain}
                      className="inline-flex items-center gap-2 rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-errorBg dark:bg-oc-dark-errorBg px-2.5 py-1 text-xs text-oc-error dark:text-oc-dark-error"
                    >
                      <span>{domain}</span>
                      <button
                        type="button"
                        onClick={() => onRemoveBlocklist(domain)}
                        aria-label={`Remove ${domain}`}
                        className="text-oc-subtle dark:text-oc-dark-subtle hover:text-oc-text dark:hover:text-oc-dark-text"
                      >
                        ×
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>

        {/* Active Inspection Modules */}
        <section className="rounded-sm border border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
          <div className="flex items-center justify-between border-b border-oc-border dark:border-oc-dark-border px-4 py-2">
            <div className="flex items-center gap-2">
              <StatusDot tone="done" size="sm" />
              <h2 className="text-2xs font-semibold uppercase tracking-wider text-oc-text dark:text-oc-dark-text">
                Active Checks
              </h2>
            </div>
            <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
              {PROTECTION_MODULES.length}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 p-3.5 sm:grid-cols-2 lg:grid-cols-3">
            {PROTECTION_MODULES.map((name) => (
              <div
                key={name}
                className="flex items-center gap-2 rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-3 py-2 text-xs text-oc-text dark:text-oc-dark-text"
              >
                <StatusDot tone="done" size="sm" />
                <span className="truncate">{name}</span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </main>
  );
}
