/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: ['class', '[data-theme="dark"]'],
  content: [
    './index.html',
    './src/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        // Core CompliAhead v1.0 Brand Palette
        navy: '#0F2433',          // Midnight Navy — Primary dark anchor & headlines
        cobalt: '#1D5CFF',        // Signal Cobalt — Primary CTAs & active pre-decision gates
        emerald: {
          brand: '#10B981',       // Forward Emerald — Strictly reserved for verified/cleared states
        },
        slateMist: '#F4F7FA',     // Slate Mist — UI cards, sidebars, subtle surfaces

        // Semantic Brand Aliases
        ca: {
          navy: '#0F2433',
          cobalt: '#1D5CFF',
          emerald: '#10B981',
          mist: '#F4F7FA',
          white: '#FFFFFF',
          surfaceDark: '#163247',
        },
      },
      fontFamily: {
        display: ['"Plus Jakarta Sans"', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      letterSpacing: {
        brand: '-0.02em',         // Wordmark & Plus Jakarta Sans headline tracking
      },
    },
  },
  plugins: [],
};
