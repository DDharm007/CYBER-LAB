import type { Config } from 'tailwindcss';

const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#090A0E',
        surface: '#101219',
        elevated: '#171A24',
        edge: '#272A35',
        primary: '#F1F2F6',
        secondary: '#9297A5',
        accent: '#8B7CFF',
        success: '#36C991',
        warning: '#E6AD58',
        critical: '#F06A72',
      },
      fontFamily: {
        sans: ['Poppins', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        DEFAULT: '4px',
        sm: '3px',
        md: '6px',
      },
    },
  },
  plugins: [],
};

export default config;
