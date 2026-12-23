import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DashboardPage } from '@/features/dashboard/DashboardPage';

describe('DashboardPage', () => {
  it('renders truthful empty states when database has zero records', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (url.endsWith('/overview')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              metrics: {
                total_scans: 0,
                open_threats: 0,
                vulnerability_findings: 0,
                active_incidents: 0,
                total_events: 0,
                integrity_baselines: 0,
              },
              recent_scans: [],
              recent_events: [],
              active_incidents: [],
            }),
          };
        }
        if (url.endsWith('/analytics')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              severity_breakdown: [{ severity: 'high', count: 0 }],
              scan_volume_by_tool: [],
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            database_status: 'online',
            rust_engine_status: 'unreachable',
            tools: [
              {
                tool_id: 'network-scanner',
                display_name: 'Network Scanner',
                enabled: true,
                engine: 'Rust / Python',
                status: 'fallback',
              },
            ],
          }),
        };
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/']}>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('No findings classified yet')).toBeInTheDocument();
    expect(await screen.findByText('No operations recorded yet')).toBeInTheDocument();
    expect(await screen.findByText('Network Scanner')).toBeInTheDocument();
  });
});
