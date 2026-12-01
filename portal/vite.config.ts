/// <reference types="vitest/config" />
import { readFileSync, existsSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// One build for every place the portal is opened (ADR-43): from disk in the SharePoint-
// synchronized folder (file://) and from a web host later. Relative paths, one classic script
// (browsers refuse ES modules from file://), data through <script> chunks (fetch is refused
// from file://), so no connection is ever needed. AH_BASE overrides the base for a web host.
const base = process.env.AH_BASE ?? './';

// Content-Security-Policy for the built site only (Vite's dev server needs inline scripts).
// Nothing may be loaded from or sent to another origin: no CDNs, fonts, analytics or APIs. This
// is also what keeps an opened diagnostic report inside the browser.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  // the app never opens a connection: data arrives through stylesheet chunks (src/lib/data.ts), and
  // a report opened in the Results Analyzer cannot be sent anywhere, same origin included
  "connect-src 'none'",
  "worker-src 'none'",
  "frame-src 'none'",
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

// The release record (public/data/release.json, written by scripts/build-catalog.ts) goes into
// index.html as a non-executable JSON block: the root of the integrity checks in src/lib/data.ts.
function releaseRecord(): Plugin {
  return {
    name: 'automation-hub-release-record',
    transformIndexHtml(html) {
      const path = 'public/data/release.json';
      if (!existsSync(path)) throw new Error('public/data/release.json is missing: run "npm run catalog" first');
      const rec = readFileSync(path, 'utf8').replace(/</g, '\\u003c');
      return html.replace('<!--RELEASE-->', `<script id="ah-release" type="application/json">${rec}</script>`);
    },
  };
}

// Built page: a classic deferred script instead of type="module" (file:// refuses modules).
function classicScript(): Plugin {
  return {
    name: 'automation-hub-classic-script',
    apply: 'build',
    enforce: 'post',
    transformIndexHtml(html) {
      return html
        .replace(/<script type="module" crossorigin src="([^"]+)"><\/script>/g, '<script defer src="$1"></script>')
        .replace(/<link rel="stylesheet" crossorigin href=/g, '<link rel="stylesheet" href=');
    },
  };
}

export default defineConfig({
  base,
  plugins: [react(), tailwindcss(), contentSecurityPolicy(), releaseRecord(), classicScript()],
  build: {
    sourcemap: false,
    chunkSizeWarningLimit: 1200,
    modulePreload: false,
    rollupOptions: { output: { format: 'iife', inlineDynamicImports: true } },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./tests/setup.ts'],
    include: ['tests/**/*.test.{ts,tsx}'],
  },
});
