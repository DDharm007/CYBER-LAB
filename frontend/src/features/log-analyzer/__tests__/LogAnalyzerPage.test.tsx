import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { LogAnalyzerPage } from '@/features/log-analyzer/LogAnalyzerPage';

describe('LogAnalyzerPage', () => {
  it('analyzes pasted logs and displays detected findings', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 201,
        json: async () => ({
          id: 'log-1',
          source_name: 'pasted-auth.log',
          detected_format: 'syslog',
          total_lines: 1,
          parsed_lines: 1,
          failed_logins: 1,
          suspicious_events: 1,
          unique_ips: 1,
          top_ips: [{ ip: '192.168.1.99', count: 1 }],
          timeline: [{ bucket: '2026-12-23T10:00Z', count: 1 }],
          findings: [
            {
              line_number: 1,
              timestamp: '2026-12-23T10:00:01+00:00',
              rule_id: 'FAILED_LOGIN',
              severity: 'medium',
              description: 'Failed authentication attempt',
              source_ip: '192.168.1.99',
              message: 'Failed password for root from 192.168.1.99',
            },
          ],
        }),
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <LogAnalyzerPage />
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Paste Raw Logs' }));
    fireEvent.change(screen.getByLabelText('Log Lines'), {
      target: { value: 'Dec 23 10:00:01 web sshd[1]: Failed password for root from 192.168.1.99' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Analyze Text/i }));

    expect(await screen.findByText('FAILED_LOGIN')).toBeInTheDocument();
    expect(screen.getAllByText('192.168.1.99').length).toBeGreaterThanOrEqual(1);
  });
});
