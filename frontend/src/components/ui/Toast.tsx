import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { cn } from '@/lib/cn';
import { useToastStore, type ToastVariant } from '@/stores/toastStore';

const variantStyles: Record<ToastVariant, { border: string; icon: typeof Info; color: string }> = {
  info: { border: 'border-accent/40', icon: Info, color: 'text-accent' },
  success: { border: 'border-success/40', icon: CheckCircle2, color: 'text-success' },
  warning: { border: 'border-warning/40', icon: AlertTriangle, color: 'text-warning' },
  critical: { border: 'border-critical/40', icon: AlertCircle, color: 'text-critical' },
};

export function ToastViewport() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);

  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 w-full max-w-sm pointer-events-none"
    >
      {toasts.map((item) => {
        const style = variantStyles[item.variant];
        const Icon = style.icon;
        return (
          <div
            key={item.id}
            role="status"
            className={cn(
              'pointer-events-auto flex items-start gap-2.5 bg-elevated border rounded-md px-3.5 py-3',
              style.border,
            )}
          >
            <Icon className={cn('h-4 w-4 shrink-0 mt-0.5', style.color)} aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="text-xs font-medium text-primary">{item.title}</p>
              {item.description && (
                <p className="text-xs text-secondary mt-0.5 break-words">{item.description}</p>
              )}
            </div>
            <button
              type="button"
              onClick={() => dismiss(item.id)}
              aria-label="Dismiss notification"
              className="text-secondary hover:text-primary"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
