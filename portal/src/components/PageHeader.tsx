import type { ReactNode } from 'react';
import { cn } from '../lib/utils';

/** Interior page heading: functional, no artwork (the masthead is the Overview's alone). */
export function PageHeader({ eyebrow, title, description, actions, children }: {
  eyebrow?: string; title: ReactNode; description?: ReactNode; actions?: ReactNode; children?: ReactNode;
}) {
  return (
    <header className="border-b border-line">
      <div className="mx-auto max-w-[1320px] px-10 pb-6 pt-9 max-md:px-5 max-md:pt-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0">
            {eyebrow && <div className="ah-eyebrow mb-3">{eyebrow}</div>}
            <h1 className="font-display text-[28px] font-semibold leading-tight tracking-[-0.01em] text-fg max-md:text-[24px]">{title}</h1>
            {description && <p className="mt-2 max-w-3xl text-[14px] text-fg-2">{description}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
        {children}
      </div>
    </header>
  );
}

export function Page({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('mx-auto max-w-[1320px] px-10 py-9 max-md:px-5 max-md:py-6', className)}>{children}</div>;
}

/** A flat section: heading on a hairline, no box. The default way to group page content. */
export function Section({ title, actions, children, className = '', size = 'md' }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; size?: 'md' | 'sm';
}) {
  return (
    <section className={className}>
      {(title || actions) && (
        <div className={cn('flex items-baseline justify-between gap-3 border-b border-line', size === 'md' ? 'mb-4 pb-3' : 'mb-3 pb-2')}>
          <h2 className={cn('font-display font-semibold text-fg', size === 'md' ? 'text-[18px]' : 'text-[15px]')}>{title}</h2>
          {actions && <div className="text-[13px]">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

/** A bordered surface, for genuine groupings only (forms, code, tables). */
export function Panel({ title, actions, children, className = '', flush = false }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; flush?: boolean;
}) {
  return (
    <section className={cn('rounded-md border border-line-strong bg-surface', className)}>
      {(title || actions) && (
        <div className="flex h-11 items-center justify-between gap-3 border-b border-line px-4">
          <h2 className="text-[14px] font-medium text-fg">{title}</h2>
          {actions}
        </div>
      )}
      <div className={flush ? '' : 'p-4'}>{children}</div>
    </section>
  );
}

export function NotDocumented({ what = 'Not documented' }: { what?: string }) {
  return <span className="text-[13px] italic text-fg-3">{what}</span>;
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-line-strong px-6 py-10 text-center">
      <div className="text-[14px] font-medium text-fg">{title}</div>
      {children && <div className="mx-auto mt-1.5 max-w-md text-[13px] text-fg-2">{children}</div>}
    </div>
  );
}
