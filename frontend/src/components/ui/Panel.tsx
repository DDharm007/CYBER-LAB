import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '@/lib/cn';

export interface PanelProps extends HTMLAttributes<HTMLElement> {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  noPadding?: boolean;
}

export function Panel({
  title,
  subtitle,
  actions,
  noPadding = false,
  className,
  children,
  ...props
}: PanelProps) {
  const hasHeader = Boolean(title || subtitle || actions);
  return (
    <section
      className={cn('bg-surface border border-edge rounded-md overflow-hidden', className)}
      {...props}
    >
      {hasHeader && (
        <header className="flex items-start justify-between gap-4 px-4 py-3 border-b border-edge">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-medium text-primary truncate">{title}</h2>}
            {subtitle && <p className="text-xs text-secondary mt-0.5">{subtitle}</p>}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={cn(!noPadding && 'p-4')}>{children}</div>
    </section>
  );
}
