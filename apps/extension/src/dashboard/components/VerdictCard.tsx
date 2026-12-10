import type { ScanVerdict } from '@scam-shield/protocol';
import { LEVEL_LABELS, actionLabel } from '../format.js';
import { StatusDot, levelToTone, toneTextClass } from './StatusDot.js';

interface VerdictCardProps {
  verdict: ScanVerdict;
}

export function VerdictCard({ verdict }: VerdictCardProps) {
  const tone = levelToTone(verdict.level);

  return (
    <aside className="flex h-full w-full lg:w-detail shrink-0 flex-col border-l border-oc-border dark:border-oc-dark-border bg-oc-panel dark:bg-oc-dark-panel overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-oc-border dark:border-oc-dark-border px-4 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <StatusDot tone={tone} size="md" />
          <span className={`text-xs font-semibold uppercase tracking-wider ${toneTextClass(tone)}`}>
            {LEVEL_LABELS[verdict.level]}
          </span>
          <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs tabular-nums text-oc-text dark:text-oc-dark-text">
            {verdict.score}%
          </span>
          <span className="rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs text-oc-subtle dark:text-oc-dark-subtle">
            {actionLabel(verdict.action)}
          </span>
        </div>
        <span className="shrink-0 text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
          {verdict.totalLatencyMs.toFixed(1)} ms
        </span>
      </div>

      <div className="flex-1 overflow-y-auto">
        <div className="border-b border-oc-border dark:border-oc-dark-border px-4 py-3">
          <div className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
            Target
          </div>
          <div className="mt-0.5 break-all text-xs text-oc-text dark:text-oc-dark-text">
            {verdict.url}
          </div>
        </div>

        {verdict.degraded && verdict.degradedReasons.length > 0 && (
          <div className="border-b border-oc-border dark:border-oc-dark-border bg-oc-attentionBg dark:bg-oc-dark-attentionBg px-4 py-2.5 text-xs text-oc-attention dark:text-oc-dark-attention space-y-1">
            <div className="text-2xs font-semibold uppercase tracking-wider">Degraded scan</div>
            {verdict.degradedReasons.map((reason) => (
              <div key={reason} className="text-oc-text dark:text-oc-dark-text">
                {reason}
              </div>
            ))}
          </div>
        )}

        <dl className="grid grid-cols-3 gap-3 border-b border-oc-border dark:border-oc-dark-border px-4 py-3 text-xs">
          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Rules &amp; Code
            </dt>
            <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-text dark:text-oc-dark-text">
              {verdict.ruleScore}%
            </dd>
            <dd className="text-2xs text-oc-muted dark:text-oc-dark-muted">tier 0</dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Text AI
            </dt>
            <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-text dark:text-oc-dark-text">
              {verdict.textModel.state === 'ran' && verdict.textModel.score !== null
                ? `${verdict.textModel.score}%`
                : '—'}
            </dd>
            <dd className="truncate text-2xs text-oc-muted dark:text-oc-dark-muted">
              {verdict.textModel.state === 'ran'
                ? `${verdict.textModel.latencyMs ?? 0}ms`
                : verdict.textModel.state.replaceAll('_', ' ')}
            </dd>
          </div>

          <div>
            <dt className="text-2xs uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Vision AI
            </dt>
            <dd className="mt-0.5 text-sm font-semibold tabular-nums text-oc-text dark:text-oc-dark-text">
              {verdict.visionModel.state === 'ran' && verdict.visionModel.score !== null
                ? `${verdict.visionModel.score}%`
                : '—'}
            </dd>
            <dd className="truncate text-2xs text-oc-muted dark:text-oc-dark-muted">
              {verdict.visionModel.state === 'ran'
                ? `${verdict.visionModel.label ?? 'ok'} · ${verdict.visionModel.latencyMs ?? 0}ms`
                : verdict.visionModel.state.replaceAll('_', ' ')}
            </dd>
          </div>
        </dl>

        <div className="px-4 py-3">
          <div className="flex items-center gap-2">
            <h3 className="text-2xs font-semibold uppercase tracking-wider text-oc-muted dark:text-oc-dark-muted">
              Signals
            </h3>
            <span className="text-2xs tabular-nums text-oc-muted dark:text-oc-dark-muted">
              {verdict.signals.length}
            </span>
          </div>

          {verdict.signals.length === 0 ? (
            <div className="mt-2 text-xs text-oc-muted dark:text-oc-dark-muted">No signals.</div>
          ) : (
            <ul className="mt-2 space-y-2">
              {verdict.signals.map((sig) => (
                <li
                  key={sig.id}
                  className="rounded-sm border border-oc-borderSubtle dark:border-oc-dark-borderSubtle bg-oc-bg dark:bg-oc-dark-bg px-2.5 py-2 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-medium text-oc-text dark:text-oc-dark-text">
                      {sig.summary}
                    </span>
                    <span className="shrink-0 rounded-sm bg-oc-element dark:bg-oc-dark-element px-1.5 py-0.5 text-2xs tabular-nums text-oc-subtle dark:text-oc-dark-subtle">
                      {sig.source} · {sig.weight}
                    </span>
                  </div>
                  <div className="mt-1 text-2xs text-oc-subtle dark:text-oc-dark-subtle">
                    {sig.detail}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </aside>
  );
}
