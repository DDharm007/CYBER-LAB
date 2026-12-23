import { FileBarChart2, Search, Settings } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { cn } from '@/lib/cn';
import { DASHBOARD_NAV, TOOLS } from '@/lib/tools';

interface CommandItem {
  id: string;
  label: string;
  description: string;
  route: string;
  code?: string;
  icon: typeof Search;
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  const items = useMemo<CommandItem[]>(
    () => [
      {
        id: DASHBOARD_NAV.id,
        label: DASHBOARD_NAV.name,
        description: DASHBOARD_NAV.description,
        route: DASHBOARD_NAV.route,
        code: DASHBOARD_NAV.code,
        icon: DASHBOARD_NAV.icon,
      },
      ...TOOLS.map((tool) => ({
        id: tool.id,
        label: tool.name,
        description: tool.description,
        route: tool.route,
        code: tool.code,
        icon: tool.icon,
      })),
      {
        id: 'reports',
        label: 'Reports & Analytics',
        description: 'Cross-tool visualisations, unified findings, and PDF/CSV/JSON exports.',
        route: '/reports',
        code: 'RPT',
        icon: FileBarChart2,
      },
      {
        id: 'settings',
        label: 'Account & Security Settings',
        description: 'Manage profile, sessions, roles, and audit logs.',
        route: '/settings',
        code: 'CFG',
        icon: Settings,
      },
    ],
    [],
  );

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    if (!term) return items;
    return items.filter(
      (item) =>
        item.label.toLowerCase().includes(term) ||
        item.description.toLowerCase().includes(term) ||
        (item.code ?? '').toLowerCase().includes(term),
    );
  }, [items, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((idx) => (filtered.length === 0 ? 0 : (idx + 1) % filtered.length));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((idx) =>
          filtered.length === 0 ? 0 : (idx - 1 + filtered.length) % filtered.length,
        );
      } else if (e.key === 'Enter' && filtered[activeIndex]) {
        e.preventDefault();
        navigate(filtered[activeIndex].route);
        onClose();
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [activeIndex, filtered, navigate, onClose, open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-black/70"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl bg-surface border border-edge rounded-md overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 px-3.5 border-b border-edge">
          <Search className="h-4 w-4 text-secondary shrink-0" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to tool, dashboard, or setting..."
            aria-label="Search commands"
            className="w-full h-11 bg-transparent text-sm text-primary placeholder:text-secondary/60 focus:outline-none"
          />
          <kbd className="text-[10px] font-mono text-secondary border border-edge bg-canvas px-1.5 py-0.5 rounded-sm">
            ESC
          </kbd>
        </div>
        <div className="max-h-80 overflow-y-auto py-1.5" role="listbox">
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-secondary">
              No matching commands found.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={active}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    navigate(item.route);
                    onClose();
                  }}
                  className={cn(
                    'w-full flex items-center gap-3 px-3.5 py-2.5 text-left transition-colors',
                    active ? 'bg-elevated text-primary' : 'text-secondary hover:text-primary',
                  )}
                >
                  <Icon
                    className={cn('h-4 w-4 shrink-0', active ? 'text-accent' : 'text-secondary')}
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-primary truncate">{item.label}</div>
                    <div className="text-[11px] text-secondary truncate">{item.description}</div>
                  </div>
                  {item.code && (
                    <span className="text-[10px] font-mono text-secondary shrink-0">
                      {item.code}
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
