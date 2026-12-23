import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

export interface StatMetricProps {
  label: string;
  value: string | number;
  subtext?: string;
  icon?: ReactNode;
  tone?: 'default' | 'accent' | 'success' | 'warning' | 'critical';
  className?: string;
}

const valueToneClasses: Record<NonNullable<StatMetricProps['tone']>, string> = {
  default: 'text-primary',
  accent: 'text-accent',
  success: 'text-success',
  warning: 'text-warning',
  critical: 'text-critical',
};

export function StatMetric({
  label,
  value,
  subtext,
  icon,
  tone = 'default',
  className,
}: StatMetricProps) {
  return (
    <div
      className={cn(
        'bg-surface border border-edge rounded-md px-4 py-3 flex flex-col justify-between gap-2',
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-mono uppercase tracking-wider text-secondary">
          {label}
        </span>
        {icon && <span className="text-secondary">{icon}</span>}
      </div>
      <div>
        <div className={cn('text-2xl font-semibold tabular-nums leading-tight', valueToneClasses[tone])}>
          {value}
        </div>
        {subtext && <p className="text-xs text-secondary mt-1">{subtext}</p>}
      </div>
    </div>
  );
}
