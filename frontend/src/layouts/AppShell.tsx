import { useQuery } from '@tanstack/react-query';
import {
  ChevronLeft,
  ChevronRight,
  FileBarChart2,
  Keyboard,
  LogOut,
  Menu,
  Search,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { Suspense, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { CommandPalette } from '@/components/CommandPalette';
import { ErrorBoundary } from '@/components/ErrorBoundary';
import { KeyboardShortcutsModal } from '@/components/KeyboardShortcutsModal';
import { Badge, Skeleton } from '@/components/ui';
import { apiRequest } from '@/lib/api';
import { cn } from '@/lib/cn';
import { DASHBOARD_NAV, findToolByPath, TOOL_CATEGORIES, TOOLS } from '@/lib/tools';
import { useAuthStore } from '@/stores/authStore';

interface HealthPayload {
  status: 'healthy' | 'degraded';
  dependencies?: {
    rust_engine?: {
      status: string;
    };
  };
}

async function fetchHealth(): Promise<HealthPayload> {
  const response = await fetch('/api/v1/health');
  if (!response.ok) {
    throw new Error(`Health check returned ${response.status}`);
  }
  return (await response.json()) as HealthPayload;
}

export function AppShell() {
  const location = useLocation();
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const refreshToken = useAuthStore((s) => s.refreshToken);
  const clearSession = useAuthStore((s) => s.clearSession);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const pendingChordRef = useRef<number | null>(null);

  const handleLogout = async () => {
    try {
      await apiRequest('/auth/logout', {
        method: 'POST',
        body: { refresh_token: refreshToken },
        skipAuth: true,
      });
    } catch {
      // Clear local session regardless of network outcome
    }
    clearSession();
    navigate('/login', { replace: true });
  };

  const activeItem = findToolByPath(location.pathname);

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: fetchHealth,
    refetchInterval: 30_000,
    retry: 0,
  });

  useEffect(() => {
    const isEditableTarget = (target: EventTarget | null): boolean => {
      if (!(target instanceof HTMLElement)) return false;
      const tag = target.tagName;
      return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable;
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShortcutsOpen(false);
        setPaletteOpen((open) => !open);
        return;
      }

      if (e.ctrlKey || e.metaKey || e.altKey || isEditableTarget(e.target)) {
        return;
      }

      if (e.key === '?') {
        e.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen((open) => !open);
        return;
      }

      const lower = e.key.toLowerCase();
      const now = Date.now();
      if (pendingChordRef.current && now - pendingChordRef.current <= 1000) {
        const routes: Record<string, string> = {
          d: '/',
          s: '/tools/siem',
          i: '/tools/incidents',
          r: '/reports',
        };
        const dest = routes[lower];
        pendingChordRef.current = null;
        if (dest) {
          e.preventDefault();
          navigate(dest);
          return;
        }
      }

      if (lower === 'g') {
        pendingChordRef.current = now;
      } else {
        pendingChordRef.current = null;
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [navigate]);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const statusMeta = healthQuery.isError
    ? { label: 'API Offline', dot: 'bg-critical', text: 'text-critical' }
    : healthQuery.isLoading
      ? { label: 'Checking', dot: 'bg-secondary', text: 'text-secondary' }
      : healthQuery.data?.status === 'healthy'
        ? { label: 'Operational', dot: 'bg-success', text: 'text-success' }
        : { label: 'Degraded', dot: 'bg-warning', text: 'text-warning' };

  const breadcrumbLabel =
    location.pathname === '/settings'
      ? 'Settings'
      : location.pathname === '/reports'
        ? 'Reports & Analytics'
        : activeItem?.name ?? 'Workspace';

  const renderNavContent = (isCompact: boolean) => (
    <div className="flex flex-col h-full">
      <div
        className={cn(
          'h-12 flex items-center border-b border-edge px-3 shrink-0',
          isCompact ? 'justify-center' : 'justify-between',
        )}
      >
        <Link
          to="/"
          className="flex items-center gap-2 min-w-0"
          aria-label="CYBER//LAB Home"
        >
          <Shield className="h-4 w-4 text-accent shrink-0" aria-hidden="true" />
          {!isCompact && (
            <span className="font-mono text-sm font-semibold tracking-wider text-primary truncate">
              CYBER<span className="text-accent">//</span>LAB
            </span>
          )}
        </Link>
        {!isCompact && (
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation menu"
            className="lg:hidden text-secondary hover:text-primary p-1"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        )}
      </div>

      <nav className="flex-1 overflow-y-auto py-3 space-y-4" aria-label="Primary">
        <div className="px-2">
          <NavLink
            to={DASHBOARD_NAV.route}
            end
            title={isCompact ? DASHBOARD_NAV.name : undefined}
            className={({ isActive }) =>
              cn(
                'relative flex items-center gap-2.5 h-8 px-2.5 rounded-sm text-xs transition-colors',
                isActive
                  ? 'bg-elevated text-primary font-medium'
                  : 'text-secondary hover:text-primary hover:bg-elevated/50',
                isCompact && 'justify-center px-0',
              )
            }
          >
            {({ isActive }) => (
              <>
                {isActive && (
                  <span
                    className="absolute left-0 top-1.5 bottom-1.5 w-0.5 bg-accent rounded-r"
                    aria-hidden="true"
                  />
                )}
                <DASHBOARD_NAV.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                {!isCompact && <span className="truncate">{DASHBOARD_NAV.shortName}</span>}
              </>
            )}
          </NavLink>
        </div>

        {TOOL_CATEGORIES.map((category) => {
          const groupTools = TOOLS.filter((t) => t.category === category);
          return (
            <div key={category} className="space-y-0.5 px-2">
              {!isCompact && (
                <div className="px-2.5 pb-1 text-[10px] font-mono uppercase tracking-wider text-secondary/70">
                  {category}
                </div>
              )}
              {groupTools.map((tool) => {
                const Icon = tool.icon;
                return (
                  <NavLink
                    key={tool.id}
                    to={tool.route}
                    title={isCompact ? `${tool.code} ${tool.name}` : undefined}
                    className={({ isActive }) =>
                      cn(
                        'relative flex items-center gap-2.5 h-8 px-2.5 rounded-sm text-xs transition-colors',
                        isActive
                          ? 'bg-elevated text-primary font-medium'
                          : 'text-secondary hover:text-primary hover:bg-elevated/50',
                        isCompact && 'justify-center px-0',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {isActive && (
                          <span
                            className="absolute left-0 top-1.5 bottom-1.5 w-0.5 bg-accent rounded-r"
                            aria-hidden="true"
                          />
                        )}
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {!isCompact && (
                          <>
                            <span className="truncate flex-1">{tool.shortName}</span>
                            <span className="text-[10px] font-mono text-secondary/60">
                              {tool.code}
                            </span>
                          </>
                        )}
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className="border-t border-edge p-2 space-y-1 shrink-0">
        <NavLink
          to="/reports"
          title={isCompact ? 'Reports & Analytics' : undefined}
          className={({ isActive }) =>
            cn(
              'flex items-center gap-2.5 h-8 px-2.5 rounded-sm text-xs transition-colors',
              isActive
                ? 'bg-elevated text-primary font-medium'
                : 'text-secondary hover:text-primary hover:bg-elevated/50',
              isCompact && 'justify-center px-0',
            )
          }
        >
          <FileBarChart2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          {!isCompact && <span>Reports</span>}
        </NavLink>
        <NavLink
          to="/settings"
          title={isCompact ? 'Settings' : undefined}
          className={({ isActive }) =>
            cn(
              'flex items-center gap-2.5 h-8 px-2.5 rounded-sm text-xs transition-colors',
              isActive
                ? 'bg-elevated text-primary font-medium'
                : 'text-secondary hover:text-primary hover:bg-elevated/50',
              isCompact && 'justify-center px-0',
            )
          }
        >
          <Settings className="h-4 w-4 shrink-0" aria-hidden="true" />
          {!isCompact && <span>Settings</span>}
        </NavLink>
        <button
          type="button"
          onClick={() => setCollapsed((c) => !c)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className={cn(
            'hidden lg:flex w-full items-center gap-2.5 h-8 px-2.5 rounded-sm text-xs text-secondary hover:text-primary hover:bg-elevated/50 transition-colors',
            isCompact && 'justify-center px-0',
          )}
        >
          {collapsed ? (
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          ) : (
            <>
              <ChevronLeft className="h-4 w-4" aria-hidden="true" />
              <span>Collapse</span>
            </>
          )}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-canvas text-primary flex">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-1.5 focus:rounded-sm focus:bg-accent focus:text-white focus:text-xs focus:font-medium"
      >
        Skip to main content
      </a>

      {/* Desktop navigation rail */}
      <aside
        className={cn(
          'hidden lg:flex flex-col shrink-0 bg-surface border-r border-edge sticky top-0 h-screen transition-[width] duration-150',
          collapsed ? 'w-[60px]' : 'w-[228px]',
        )}
      >
        {renderNavContent(collapsed)}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden flex"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[240px] bg-surface border-r border-edge h-full">
            {renderNavContent(false)}
          </aside>
        </div>
      )}

      {/* Main workspace column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-12 bg-surface border-b border-edge px-4 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden text-secondary hover:text-primary p-1 -ml-1 rounded-sm hover:bg-elevated"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-xs min-w-0">
              <span className="font-mono text-secondary hidden sm:inline">CYBER//LAB</span>
              <span className="text-edge hidden sm:inline">/</span>
              <span className="font-medium text-primary truncate">{breadcrumbLabel}</span>
            </nav>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="flex items-center gap-2 h-7 px-2.5 rounded-sm border border-edge bg-canvas text-xs text-secondary hover:text-primary hover:border-[#3a3e4d] transition-colors"
              aria-label="Open command palette"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Search</span>
              <kbd className="hidden sm:inline text-[10px] font-mono text-secondary/80 border border-edge px-1 rounded-sm">
                Ctrl+K
              </kbd>
            </button>

            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              aria-label="Show keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              className="hidden sm:flex h-7 w-7 items-center justify-center rounded-sm border border-edge bg-canvas text-secondary hover:text-primary hover:border-[#3a3e4d] transition-colors"
            >
              <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />
            </button>

            <div
              className="flex items-center gap-1.5 h-7 px-2.5 rounded-sm border border-edge bg-canvas text-[11px] font-mono"
              title={
                healthQuery.data?.dependencies?.rust_engine?.status
                  ? `Rust engine: ${healthQuery.data.dependencies.rust_engine.status}`
                  : 'Backend API health probe'
              }
            >
              <span className={cn('h-1.5 w-1.5 rounded-full', statusMeta.dot)} aria-hidden="true" />
              <span className={cn('hidden md:inline', statusMeta.text)}>{statusMeta.label}</span>
            </div>

            {user && (
              <div className="flex items-center gap-2 pl-2 border-l border-edge">
                <span className="hidden sm:inline text-xs font-medium text-primary truncate max-w-[120px]">
                  {user.username}
                </span>
                <Badge tone="accent" className="hidden md:inline-flex">
                  {user.role}
                </Badge>
                <button
                  type="button"
                  onClick={handleLogout}
                  aria-label="Sign out"
                  title="Sign out"
                  className="h-7 w-7 flex items-center justify-center rounded-sm border border-edge bg-canvas text-secondary hover:text-critical hover:border-critical/40 transition-colors"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        </header>

        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 p-4 md:p-6 max-w-[1440px] w-full mx-auto focus:outline-none"
        >
          <ErrorBoundary>
            <Suspense
              fallback={
                <div className="space-y-4" aria-label="Loading workspace">
                  <Skeleton className="h-8 w-64" />
                  <Skeleton className="h-32 w-full" />
                  <Skeleton className="h-48 w-full" />
                </div>
              }
            >
              <Outlet />
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      <KeyboardShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </div>
  );
}
