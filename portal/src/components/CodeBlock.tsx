import { useMemo, useState } from 'react';
import Prism from 'prismjs';
import 'prismjs/components/prism-powershell';
import 'prismjs/components/prism-bash';
import { Check, Copy } from 'lucide-react';
import { cn } from '../lib/utils';

export function useCopy() {
  const [copied, setCopied] = useState(false);
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API unavailable (http, old browser): select-and-copy fallback.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } finally { document.body.removeChild(ta); }
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };
  return { copied, copy };
}

export function CopyButton({ text, label = 'Copy', className }: { text: string; label?: string; className?: string }) {
  const { copied, copy } = useCopy();
  return (
    <button type="button" onClick={() => copy(text)} aria-label={copied ? 'Copied' : label}
      className={cn('inline-flex h-6 items-center gap-1 rounded-xs px-1.5 text-[11.5px] text-fg-2 transition-colors hover:bg-hover hover:text-fg', className)}>
      {copied ? <Check className="size-3.5 text-pass" /> : <Copy className="size-3.5" />}
      {copied ? 'Copied' : label}
    </button>
  );
}

/** Highlighted code. Prism escapes the text it is given; no HTML from the source is trusted. */
export function Highlighted({ code, language }: { code: string; language: 'powershell' | 'bash' | 'text' }) {
  const html = useMemo(() => {
    if (language === 'text') return null;
    const grammar = Prism.languages[language];
    return grammar ? Prism.highlight(code, grammar, language) : null;
  }, [code, language]);
  if (html === null) return <code>{code}</code>;
  return <code dangerouslySetInnerHTML={{ __html: html }} />;
}

export function CodeBlock({ code, language = 'text', copy = true, className, wrap = false }: {
  code: string; language?: 'powershell' | 'bash' | 'text'; copy?: boolean; className?: string; wrap?: boolean;
}) {
  return (
    <div className={cn('group relative rounded-md border border-line bg-bg', className)}>
      {copy && <CopyButton text={code} className="absolute right-1.5 top-1.5 bg-bg/80 opacity-80 group-hover:opacity-100" />}
      <pre className={cn('overflow-x-auto px-3.5 py-3 pr-20 font-mono text-[12px] leading-[1.65] text-fg', wrap && 'whitespace-pre-wrap break-all')}>
        <Highlighted code={code} language={language} />
      </pre>
    </div>
  );
}
