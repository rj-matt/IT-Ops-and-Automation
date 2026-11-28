import type { ReactNode } from 'react';
export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-xs border border-line-strong bg-bg px-1 font-mono text-[10.5px] text-fg-2">{children}</kbd>;
}
