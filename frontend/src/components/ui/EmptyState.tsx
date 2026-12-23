import { Inbox } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

export interface EmptyStateProps {
  title: string;
  description: string;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ title, description, icon, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center text-center py-10 px-6 gap-2.5',
        className,
      )}
    >
      <div className="h-9 w-9 rounded border border-edge bg-elevated flex items-center justify-center text-secondary">
        {icon ?? <Inbox className="h-4 w-4" aria-hidden="true" />}
      </div>
      <div className="space-y-1 max-w-sm">
        <h3 className="text-sm font-medium text-primary">{title}</h3>
        <p className="text-xs text-secondary">{description}</p>
      </div>
      {action && <div className="mt-1">{action}</div>}
    </div>
  );
}
