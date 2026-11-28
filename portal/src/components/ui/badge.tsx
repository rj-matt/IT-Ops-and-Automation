import type { HTMLAttributes } from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-px text-[11.5px] font-medium leading-4 whitespace-nowrap [&_svg]:size-3',
  {
    variants: {
      tone: {
        neutral: 'border-line-strong text-fg-2',
        blue: 'border-blue/40 bg-blue-soft text-blue-text',
        teal: 'border-teal/35 bg-teal-soft text-teal',
        pass: 'border-pass/40 text-pass',
        warn: 'border-warn/45 text-warn',
        fail: 'border-fail/45 text-fail',
        info: 'border-info/40 text-info',
        skip: 'border-skip/40 text-skip',
        error: 'border-dashed border-fg-3/60 text-fg-2',
      },
      mono: { true: 'font-mono tracking-tight', false: '' },
    },
    defaultVariants: { tone: 'neutral', mono: false },
  },
);

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, tone, mono, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ tone, mono }), className)} {...props} />;
}
