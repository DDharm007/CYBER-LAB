import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { AppShell } from '@/layouts/AppShell';
import { DASHBOARD_NAV } from '@/lib/tools';

vi.stubGlobal(
  'fetch',
  vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ status: 'healthy', dependencies: { rust_engine: { status: 'online' } } }),
  }),
);

describe('App baseline', () => {
  it('renders the CYBER//LAB application shell and navigation', async () => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={['/']}>
          <Routes>
            <Route path="/" element={<AppShell />}>
              <Route index element={<ToolWorkspacePlaceholder tool={DASHBOARD_NAV} />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(screen.getAllByText('Security Dashboard').length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText('Operational')).toBeInTheDocument();
  });
});
