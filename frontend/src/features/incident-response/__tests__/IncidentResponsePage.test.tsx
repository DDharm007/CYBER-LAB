import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { IncidentResponsePage } from '@/features/incident-response/IncidentResponsePage';

describe('IncidentResponsePage', () => {
  it('loads incidents and opens detail panel on selection', async () => {
    const sample = {
      id: 'inc-1',
      incident_key: 'INC-2026-0001',
      title: 'SSH Brute Force Investigation',
      description: 'Escalated from SIEM',
      severity: 'high',
      status: 'open',
      category: 'intrusion',
      containment_checklist: [{ id: 'c1', label: 'Isolate host', done: false }],
      remediation_checklist: [{ id: 'r1', label: 'Rotate keys', done: false }],
      timeline: [{ timestamp: new Date().toISOString(), actor: 'admin', action: 'created', detail: 'Opened' }],
      evidence: [],
      created_at: new Date().toISOString(),
    };

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => ({
        ok: true,
        status: 200,
        json: async () => (url.endsWith('/incidents') ? [sample] : sample),
      })),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <IncidentResponsePage />
      </QueryClientProvider>,
    );

    fireEvent.click(await screen.findByText('INC-2026-0001'));
    expect(await screen.findByText('Isolate host')).toBeInTheDocument();
  });
});
