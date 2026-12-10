import type { ModelLoadState, ScanVerdict, VerdictLevel } from '@scam-shield/protocol';

export const LEVEL_ORDER: readonly VerdictLevel[] = ['scam', 'suspicious', 'safe'];

export const LEVEL_LABELS: Record<VerdictLevel, string> = {
  scam: 'Blocked',
  suspicious: 'Caution',
  safe: 'Safe',
};

export function formatMegabytes(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatRelativeTime(iso: string, nowMs = Date.now()): string {
  const diffMs = nowMs - new Date(iso).getTime();
  if (Number.isNaN(diffMs) || diffMs < 0) return 'now';
  const sec = Math.floor(diffMs / 1000);
  if (sec < 5) return 'now';
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h`;
  const days = Math.floor(hr / 24);
  return `${days}d`;
}

export function formatLocalDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function actionLabel(action: ScanVerdict['action']): string {
  switch (action) {
    case 'block_tab':
      return 'full-tab lock';
    case 'block_item':
      return 'item blocked';
    case 'warn_item':
      return 'caution';
    case 'allow':
      return 'allowed';
  }
}

export function modelStateLabel(state: ModelLoadState): string {
  switch (state) {
    case 'ready':
      return 'ready';
    case 'downloading':
      return 'downloading';
    case 'loading':
      return 'loading';
    case 'error':
      return 'error';
    case 'not_downloaded':
      return 'not installed';
  }
}
