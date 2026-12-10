import type { ModelLoadState, VerdictLevel } from '@scam-shield/protocol';

export type DotTone = 'error' | 'attention' | 'running' | 'done' | 'idle';

const DOT_CLASSES: Record<DotTone, string> = {
  error: 'bg-oc-error dark:bg-oc-dark-error',
  attention: 'bg-oc-attention dark:bg-oc-dark-attention',
  running: 'bg-oc-running dark:bg-oc-dark-running animate-pulse-dot',
  done: 'bg-oc-done dark:bg-oc-dark-done',
  idle: 'bg-oc-idle dark:bg-oc-dark-idle',
};

const SIZE_CLASSES = {
  sm: 'h-2 w-2',
  md: 'h-2.5 w-2.5',
} as const;

export function levelToTone(level: VerdictLevel): DotTone {
  switch (level) {
    case 'scam':
      return 'error';
    case 'suspicious':
      return 'attention';
    case 'safe':
      return 'done';
  }
}

export function modelStateToTone(state: ModelLoadState): DotTone {
  switch (state) {
    case 'ready':
      return 'done';
    case 'downloading':
    case 'loading':
      return 'running';
    case 'error':
      return 'error';
    case 'not_downloaded':
      return 'attention';
  }
}

export function toneTextClass(tone: DotTone): string {
  switch (tone) {
    case 'error':
      return 'text-oc-error dark:text-oc-dark-error';
    case 'attention':
      return 'text-oc-attention dark:text-oc-dark-attention';
    case 'running':
      return 'text-oc-running dark:text-oc-dark-running';
    case 'done':
      return 'text-oc-done dark:text-oc-dark-done';
    case 'idle':
      return 'text-oc-muted dark:text-oc-dark-muted';
  }
}

interface StatusDotProps {
  tone: DotTone;
  size?: 'sm' | 'md';
  title?: string;
}

export function StatusDot({ tone, size = 'sm', title }: StatusDotProps) {
  return (
    <span
      title={title}
      aria-hidden={title ? undefined : 'true'}
      className={`inline-block shrink-0 rounded-full ${SIZE_CLASSES[size]} ${DOT_CLASSES[tone]}`}
    />
  );
}
