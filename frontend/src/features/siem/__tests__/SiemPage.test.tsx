import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SiemPage } from '@/features/siem/SiemPage';

describe('SiemPage', () => {
  it('displays correlated alerts from API', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (url.includes('/metrics')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              total_events: 5,
              open_alerts: 1,
              critical_alerts: 0,
              timeline: [],
            }),
          };
        }
        if (url.includes('/alerts')) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              {
                id: 'a-1',
                rule_id: 'SIEM-001',
                title: 'Repeated auth failures from 10.9.9.9',
                severity: 'high',
                status: 'open',
                source_tool: 'log-analyzer',
                source_ip: '10.9.9.9',
                description: '5 failures in 10m',
                created_at: new Date().toISOString(),
              },
            ],
          };
        }
        return { ok: true, status: 200, json: async () => [] };
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <SiemPage />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('SIEM-001')).toBeInTheDocument();
    expect(screen.getByText('Repeated auth failures from 10.9.9.9')).toBeInTheDocument();
  });
});
