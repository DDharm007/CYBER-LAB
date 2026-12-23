import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { AppShell } from '@/layouts/AppShell';
import { DASHBOARD_NAV, TOOLS } from '@/lib/tools';

vi.stubGlobal(
  'fetch',
  vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ status: 'degraded', dependencies: { rust_engine: { status: 'unreachable' } } }),
  }),
);

function renderShell(initialPath = '/') {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/" element={<AppShell />}>
            <Route index element={<ToolWorkspacePlaceholder tool={DASHBOARD_NAV} />} />
            {TOOLS.map((t) => (
              <Route
                key={t.id}
                path={t.route.replace(/^\//, '')}
                element={<ToolWorkspacePlaceholder tool={t} />}
              />
            ))}
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('AppShell & CommandPalette', () => {
  it('opens command palette on Ctrl+K, filters tools, and navigates', async () => {
    renderShell('/');
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });

    const searchInput = await screen.findByRole('textbox', { name: 'Search commands' });
    fireEvent.change(searchInput, { target: { value: 'Phishing' } });
    fireEvent.click(screen.getByRole('option', { name: /Phishing Detector/i }));

    expect(await screen.findByText('TOOL 03')).toBeInTheDocument();
  });

  it('toggles sidebar collapse state and mobile navigation drawer', async () => {
    renderShell('/');
    const collapseBtn = screen.getByRole('button', { name: 'Collapse sidebar' });
    fireEvent.click(collapseBtn);
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument();

    const menuBtn = screen.getByRole('button', { name: 'Open navigation menu' });
    fireEvent.click(menuBtn);
    expect(await screen.findByRole('dialog', { name: 'Mobile navigation' })).toBeInTheDocument();
  });
});
