import { useMemo } from 'react';
import MarkdownIt from 'markdown-it';
import DOMPurify from 'dompurify';

// Repository Markdown only (README sections). Raw HTML in the Markdown is disabled and the
// result is sanitized again, so nothing in a document can inject markup or script.
const md = new MarkdownIt({ html: false, linkify: false, typographer: false });

export function renderMarkdown(source: string, rewriteLink?: (href: string) => string | null): string {
  const env = {};
  const tokens = md.parse(source, env);
  for (const t of tokens) {
    if (t.type !== 'inline' || !t.children) continue;
    for (const c of t.children) {
      if (c.type === 'link_open') {
        const href = String(c.attrGet('href') ?? '');
        const next = rewriteLink?.(href);
        if (next) c.attrSet('href', next);
        if (/^https?:/i.test(String(next ?? href))) { c.attrSet('rel', 'noopener noreferrer'); c.attrSet('target', '_blank'); }
      }
    }
  }
  const html = md.renderer.render(tokens, md.options, env);
  return DOMPurify.sanitize(html, { USE_PROFILES: { html: true }, ADD_ATTR: ['target'] });
}

export function Markdown({ source, rewriteLink, className = '' }: { source: string; rewriteLink?: (href: string) => string | null; className?: string }) {
  const html = useMemo(() => renderMarkdown(source, rewriteLink), [source, rewriteLink]);
  return <div className={`ah-prose ${className}`} dangerouslySetInnerHTML={{ __html: html }} />;
}
