import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ReportsAnalyticsPage } from '@/pages/ReportsAnalyticsPage';

const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input);
  if (url.includes('/platform/findings')) {
    return {
      ok: true,
      status: 200,
      json: async () => [
        {
          id: 'f-1',
          kind: 'threat',
          source_tool: 'phishing-detector',
          title: 'SIEM-003: Phishing Campaign',
          severity: 'high',
          status: 'open',
          target: 'siem',
          timestamp: '2026-12-23T12:00:00Z',
        },
      ],
    };
  }
  if (url.includes('/reports/generate') && init?.method === 'POST') {
    return {
      ok: true,
      status: 201,
      json: async () => ({
        id: 'rep-1',
        title: 'Executive Security Summary',
        report_type: 'executive',
        format: 'pdf',
        source_tool: 'platform-reporting',
        created_at: '2026-12-23T12:05:00Z',
        summary: { included_findings: 1 },
      }),
    };
  }
  return {
    ok: true,
    status: 200,
    json: async () => [
      {
        id: 'rep-1',
        title: 'Executive Security Summary',
        report_type: 'executive',
        format: 'pdf',
        source_tool: 'platform-reporting',
        created_at: '2026-12-23T12:05:00Z',
        summary: { included_findings: 1 },
      },
    ],
  };
});

vi.stubGlobal('fetch', fetchMock);

describe('ReportsAnalyticsPage', () => {
  it('renders unified findings, analytics panels, and generates reports', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ReportsAnalyticsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('SIEM-003: Phishing Campaign')).toBeInTheDocument();
    expect(screen.getByText('Findings by Severity')).toBeInTheDocument();
    expect(screen.getByText('Findings by Source Tool')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Generate Report/i }));
    expect(await screen.findByText('Executive Security Summary')).toBeInTheDocument();
  });
});
