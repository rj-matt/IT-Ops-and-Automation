import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { DEFAULT_SETTINGS, type BuilderSettings } from '../lib/command';
import type { Platform } from '../types/catalog';

// Per-browser conveniences only (theme, preferred platform, toolkit folders for the command
// builder). Never diagnostic data. Storage can be unavailable or empty: every read falls back.

export interface Settings {
  theme: 'dark' | 'light';
  platform: Platform | 'auto';
  explorerView: 'cards' | 'list';
  builder: BuilderSettings;
}

const DEFAULTS: Settings = { theme: 'dark', platform: 'auto', explorerView: 'cards', builder: DEFAULT_SETTINGS };
const KEY = 'automation-hub.settings.v1';

function load(): Settings {
  try {
    const raw = window.localStorage.getItem(KEY);
    if (!raw) return DEFAULTS;
    const v = JSON.parse(raw) as Partial<Settings>;
    return { ...DEFAULTS, ...v, builder: { ...DEFAULT_SETTINGS, ...(v.builder ?? {}) } };
  } catch {
    return DEFAULTS;
  }
}

interface SettingsState {
  settings: Settings;
  update: (patch: Partial<Settings>) => void;
  reset: () => void;
}

const Ctx = createContext<SettingsState>({ settings: DEFAULTS, update: () => {}, reset: () => {} });

export function SettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<Settings>(load);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', settings.theme === 'dark');
    try { window.localStorage.setItem(KEY, JSON.stringify(settings)); } catch { /* storage unavailable: keep in memory */ }
  }, [settings]);

  const update = useCallback((patch: Partial<Settings>) => setSettings((s) => ({ ...s, ...patch })), []);
  const reset = useCallback(() => setSettings(DEFAULTS), []);
  return <Ctx.Provider value={{ settings, update, reset }}>{children}</Ctx.Provider>;
}

export function useSettings() {
  return useContext(Ctx);
}

/** The visitor's platform, from the user agent, for picking a default tab. */
export function detectPlatform(): Platform {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  if (/Mac OS X|Macintosh/.test(ua)) return 'macOS';
  if (/Linux|X11/.test(ua) && !/Android/.test(ua)) return 'Linux';
  return 'Windows';
}
