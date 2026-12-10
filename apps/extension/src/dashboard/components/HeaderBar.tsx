import type { ThemeMode } from '../api.js';
import { StatusDot, toneTextClass, type DotTone } from './StatusDot.js';

export type ViewId = 'overview' | 'scanner' | 'activity' | 'models' | 'rules';

interface HeaderBarProps {
  activeView: ViewId;
  threatsCount: number;
  protectionEnabled: boolean;
  readyModelsCount: number;
  modelsBusy: boolean;
  theme: ThemeMode;
  onSelectView: (view: ViewId) => void;
  onToggleProtection: () => void;
  onToggleTheme: () => void;
}

export function HeaderBar({
  activeView,
  threatsCount,
  protectionEnabled,
  readyModelsCount,
  modelsBusy,
  theme,
  onSelectView,
  onToggleProtection,
  onToggleTheme,
}: HeaderBarProps) {
  let statusDotTone: DotTone = 'done';
  if (!protectionEnabled) {
    statusDotTone = 'idle';
  } else if (modelsBusy) {
    statusDotTone = 'running';
  } else if (readyModelsCount < 2) {
    statusDotTone = 'attention';
  }

  const navItems: readonly {
    id: ViewId;
    label: string;
    badge?: string;
    tone?: DotTone;
  }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'scanner', label: 'Scanner' },
    {
      id: 'activity',
      label: 'Activity',
      badge: threatsCount > 0 ? String(threatsCount) : undefined,
      tone: threatsCount > 0 ? 'error' : undefined,
    },
    {
      id: 'models',
      label: 'Models',
      badge: `${readyModelsCount}/2`,
      tone: modelsBusy ? 'running' : readyModelsCount === 2 ? 'done' : 'attention',
    },
    { id: 'rules', label: 'Rules' },
  ];

  return (
    <header className="shrink-0 border-b border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
        <div className="flex items-center gap-5 overflow-x-auto">
          <button
            type="button"
            onClick={() => onSelectView('overview')}
            className="flex items-center gap-2 pr-1 text-left"
          >
            <StatusDot tone={statusDotTone} size="sm" />
            <h1 className="text-sm font-semibold tracking-tight text-oc-text dark:text-oc-dark-text">
              scam-shield
            </h1>
          </button>

          <nav aria-label="Primary" className="flex items-center gap-1">
            {navItems.map((item) => {
              const isSelected = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectView(item.id)}
                  className={`flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-xs transition-colors ${
                    isSelected
                      ? 'bg-oc-element dark:bg-oc-dark-element text-oc-text dark:text-oc-dark-text font-medium'
                      : 'text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text'
                  }`}
                >
                  {item.tone && <StatusDot tone={item.tone} size="sm" />}
                  <span>{item.label}</span>
                  {item.badge && (
                    <span
                      className={`tabular-nums text-2xs ${
                        item.tone
                          ? toneTextClass(item.tone)
                          : 'text-oc-subtle dark:text-oc-dark-subtle'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onToggleProtection}
            aria-pressed={protectionEnabled}
            className={`rounded-sm border px-2.5 py-1 text-xs transition-colors ${
              protectionEnabled
                ? 'border-oc-border dark:border-oc-dark-border text-oc-done dark:text-oc-dark-done hover:border-oc-borderActive dark:hover:border-oc-dark-borderActive'
                : 'border-oc-attention dark:border-oc-dark-attention bg-oc-attentionBg dark:bg-oc-dark-attentionBg text-oc-attention dark:text-oc-dark-attention'
            }`}
          >
            {protectionEnabled ? 'Active' : 'Paused'}
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            className="rounded-sm border border-oc-border dark:border-oc-dark-border px-2 py-1 text-xs text-oc-muted dark:text-oc-dark-muted hover:text-oc-text dark:hover:text-oc-dark-text transition-colors"
          >
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>
        </div>
      </div>
    </header>
  );
}
