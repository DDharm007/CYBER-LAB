import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { BruteForcePage } from '@/features/brute-force/BruteForcePage';

describe('BruteForcePage', () => {
  it('runs detection and displays flagged patterns', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
        if (init?.method === 'POST') {
          return {
            ok: true,
            status: 201,
            json: async () => ({
              id: 'bf-1',
              total_failures: 5,
              suppressed_failures: 0,
              unique_source_ips: 1,
              unique_accounts: 1,
              detection_count: 1,
              top_offenders: [],
              detections: [
                {
                  threat_id: 'th-1',
                  pattern: 'credential_brute_force',
                  severity: 'high',
                  status: 'open',
                  source_ip: '10.2.2.2',
                  target_account: null,
                  attempt_count: 5,
                  distinct_accounts: 1,
                  description: '5 failed logins from 10.2.2.2 within 300s window.',
                },
              ],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => [] };
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <BruteForcePage />
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByLabelText(/Authentication Logs/i), {
      target: { value: 'Failed password for root from 10.2.2.2' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Run Detection/i }));

    expect(await screen.findByText('credential_brute_force')).toBeInTheDocument();
  });
});
