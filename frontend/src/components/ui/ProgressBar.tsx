import { cn } from '@/lib/cn';

export interface ProgressBarProps {
  value: number;
  max?: number;
  label?: string;
  tone?: 'accent' | 'success' | 'warning' | 'critical';
  className?: string;
}

const barToneClasses = {
  accent: 'bg-accent',
  success: 'bg-success',
  warning: 'bg-warning',
  critical: 'bg-critical',
};

export function ProgressBar({
  value,
  max = 100,
  label,
  tone = 'accent',
  className,
}: ProgressBarProps) {
  const safeMax = max <= 0 ? 100 : max;
  const pct = Math.max(0, Math.min(100, Math.round((value / safeMax) * 100)));

  return (
    <div className={cn('space-y-1', className)}>
      {label && (
        <div className="flex items-center justify-between text-[11px] font-mono text-secondary">
          <span>{label}</span>
          <span className="tabular-nums">{pct}%</span>
        </div>
      )}
      <div
        role="progressbar"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-1.5 w-full bg-canvas border border-edge rounded-sm overflow-hidden"
      >
        <div
          className={cn('h-full transition-all duration-200', barToneClasses[tone])}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}
