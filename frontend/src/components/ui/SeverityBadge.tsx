import { Badge, type BadgeTone } from './Badge';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

const severityMap: Record<SeverityLevel, { tone: BadgeTone; label: string }> = {
  critical: { tone: 'critical', label: 'CRITICAL' },
  high: { tone: 'critical', label: 'HIGH' },
  medium: { tone: 'warning', label: 'MEDIUM' },
  low: { tone: 'success', label: 'LOW' },
  info: { tone: 'neutral', label: 'INFO' },
};

export interface SeverityBadgeProps {
  severity: SeverityLevel;
  className?: string;
}

export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const entry = severityMap[severity] ?? severityMap.info;
  return (
    <Badge tone={entry.tone} className={className}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {entry.label}
    </Badge>
  );
}
