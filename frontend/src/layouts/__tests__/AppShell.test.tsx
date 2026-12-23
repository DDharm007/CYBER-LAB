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
            <Route
              index
              element={
                <div>
                  <ToolWorkspacePlaceholder tool={DASHBOARD_NAV} />
                  <input aria-label="Test input" />
                </div>
              }
            />
            <Route path="reports" element={<div>Reports Workspace</div>} />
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

  it('provides skip link, opens shortcuts modal on ?, and supports G+R chord navigation', async () => {
    renderShell('/');
    expect(screen.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute(
      'href',
      '#main-content',
    );

    fireEvent.keyDown(window, { key: '?' });
    expect(await screen.findByRole('dialog', { name: 'Keyboard Shortcuts' })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Keyboard Shortcuts' })).not.toBeInTheDocument();

    // Ignored inside inputs
    const input = screen.getByRole('textbox', { name: 'Test input' });
    fireEvent.keyDown(input, { key: 'g' });
    fireEvent.keyDown(input, { key: 'r' });
    expect(screen.queryByText('Reports Workspace')).not.toBeInTheDocument();

    // Works globally
    fireEvent.keyDown(window, { key: 'g' });
    fireEvent.keyDown(window, { key: 'r' });
    expect(await screen.findByText('Reports Workspace')).toBeInTheDocument();
  });
});
