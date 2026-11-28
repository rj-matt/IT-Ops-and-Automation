import { parseHelp } from '../lib/helptext';
import { NotDocumented } from './PageHeader';

export function HelpText({ text }: { text?: string }) {
  const blocks = parseHelp(text);
  if (!blocks.length) return <NotDocumented />;
  return (
    <div className="space-y-3 text-[14px] leading-relaxed text-fg-2">
      {blocks.map((b, i) => {
        if (b.kind === 'heading') return <h3 key={i} className="ah-label pt-2">{b.text}</h3>;
        if (b.kind === 'para') return <p key={i}>{b.text}</p>;
        if (b.kind === 'steps') return <ol key={i} className="list-decimal space-y-1 pl-5 marker:font-mono marker:text-[12px] marker:text-fg-3">{b.items.map((t, j) => <li key={j}>{t}</li>)}</ol>;
        return (
          <dl key={i} className="divide-y divide-line border-y border-line">
            {b.rows.map((r, j) => (
              <div key={j} className="grid grid-cols-[150px_minmax(0,1fr)] gap-4 py-2 max-sm:grid-cols-1 max-sm:gap-0.5">
                <dt className="text-[13px] font-medium text-fg">{r.term}</dt>
                <dd className="text-[13.5px]">{r.text}</dd>
              </div>
            ))}
          </dl>
        );
      })}
    </div>
  );
}
