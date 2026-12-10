import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: 'class',
  content: ['./src/**/*.{ts,tsx,html}'],
  theme: {
    extend: {
      zIndex: {
        overlay: '2147483647',
        itemOverlay: '2147483640',
      },
      fontFamily: {
        mono: [
          'JetBrains Mono',
          'Geist Mono',
          'SF Mono',
          'Menlo',
          'Monaco',
          'Consolas',
          'ui-monospace',
          'monospace',
        ],
      },
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem' }],
        xs: ['0.75rem', { lineHeight: '1.125rem' }],
        sm: ['0.8125rem', { lineHeight: '1.25rem' }],
        base: ['0.875rem', { lineHeight: '1.375rem' }],
      },
      colors: {
        oc: {
          bg: '#faf4ed',
          panel: '#fffaf3',
          element: '#f2e9e1',
          hover: '#f4ede8',
          border: '#dfdad9',
          borderSubtle: '#f0e8e0',
          borderActive: '#286983',
          text: '#575279',
          muted: '#9893a5',
          subtle: '#797593',
          attention: '#ea9d34',
          attentionBg: '#fdf3e2',
          error: '#b4637a',
          errorBg: '#fce5e8',
          running: '#c2410c',
          runningBg: '#faeae2',
          done: '#286983',
          doneBg: '#e5f2f3',
          idle: '#9893a5',
          accent: '#56949f',
          iris: '#907aa9',
          dark: {
            bg: '#181818',
            panel: '#1e1e1e',
            element: '#252526',
            hover: '#2a2a2c',
            border: '#333336',
            borderSubtle: '#262628',
            borderActive: '#4fc1ff',
            text: '#d4d4d4',
            muted: '#858585',
            subtle: '#a3a3a3',
            attention: '#cca700',
            attentionBg: '#2e2814',
            error: '#f14c4c',
            errorBg: '#331b1b',
            running: '#4fc1ff',
            runningBg: '#162834',
            done: '#81b88b',
            doneBg: '#1b2b20',
            idle: '#737373',
            accent: '#4ec9b0',
            iris: '#c586c0',
          },
        },
      },
      width: {
        popup: '23rem',
        detail: '28rem',
      },
      keyframes: {
        pulseDot: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.3' },
        },
      },
      animation: {
        'pulse-dot': 'pulseDot 1.6s ease-in-out infinite',
      },
    },
  },
  plugins: [],
};

export default config;
