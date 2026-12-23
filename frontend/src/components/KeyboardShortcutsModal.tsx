import { Keyboard, X } from 'lucide-react';
import { useEffect } from 'react';

interface ShortcutEntry {
  keys: string[];
  description: string;
}

const SHORTCUTS: ShortcutEntry[] = [
  { keys: ['Ctrl', 'K'], description: 'Open global command palette' },
  { keys: ['?'], description: 'Show keyboard shortcuts reference' },
  { keys: ['G', 'D'], description: 'Navigate to Security Dashboard' },
  { keys: ['G', 'S'], description: 'Navigate to Mini SIEM' },
  { keys: ['G', 'I'], description: 'Navigate to Incident Response' },
  { keys: ['G', 'R'], description: 'Navigate to Reports & Analytics' },
  { keys: ['Esc'], description: 'Close active dialog or modal' },
];

export interface KeyboardShortcutsModalProps {
  open: boolean;
  onClose: () => void;
}

export function KeyboardShortcutsModal({ open, onClose }: KeyboardShortcutsModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard Shortcuts"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md bg-surface border border-edge rounded-md overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-edge">
          <div className="flex items-center gap-2 text-primary text-sm font-medium">
            <Keyboard className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>Keyboard Shortcuts</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close keyboard shortcuts"
            className="text-secondary hover:text-primary p-1 rounded-sm hover:bg-elevated"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
        <div className="divide-y divide-edge/60">
          {SHORTCUTS.map((entry) => (
            <div
              key={entry.description}
              className="flex items-center justify-between px-4 py-2.5 text-xs"
            >
              <span className="text-secondary">{entry.description}</span>
              <span className="flex items-center gap-1 shrink-0 ml-4">
                {entry.keys.map((key) => (
                  <kbd
                    key={key}
                    className="font-mono text-[10px] text-primary bg-canvas border border-edge px-1.5 py-0.5 rounded-sm"
                  >
                    {key}
                  </kbd>
                ))}
              </span>
            </div>
          ))}
        </div>
        <div className="px-4 py-2.5 border-t border-edge bg-canvas/50 text-[11px] text-secondary">
          Navigation chords ignore keystrokes while typing inside input fields.
        </div>
      </div>
    </div>
  );
}
