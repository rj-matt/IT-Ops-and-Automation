/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// The portal is served from https://rj-matt.github.io/IT-Ops-and-Automation/ (GitHub Pages
// project site). Override with AH_BASE=/ for a root deployment or local preview.
const base = process.env.AH_BASE ?? '/IT-Ops-and-Automation/';

// Content-Security-Policy for the built site only (Vite's dev server needs inline scripts).
// Nothing may be loaded from or sent to another origin: no CDNs, fonts, analytics or APIs. This
// is also what keeps an opened diagnostic report inside the browser.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
].join('; ');

function contentSecurityPolicy(): Plugin {
  return {
    name: 'automation-hub-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace('<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${CSP}" />`);
    },
  };
}

export default defineConfig({
  base,
  plugins: [react(), tailwindcss(), contentSecurityPolicy()],
  build: { sourcemap: false, chunkSizeWarningLimit: 900 },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./tests/setup.ts'],
    include: ['tests/**/*.test.{ts,tsx}'],
  },
});
