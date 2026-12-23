import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NetworkScannerPage } from '@/features/network-scanner/NetworkScannerPage';
import { useAuthStore } from '@/stores/authStore';

describe('NetworkScannerPage', () => {
  beforeEach(() => {
    useAuthStore.getState().setSession(
      {
        id: 'u-1',
        email: 'op@cyberlab.example',
        username: 'op',
        role: 'analyst',
        permissions: ['tools:use', 'scans:execute', 'scans:read', 'reports:export'],
        is_active: true,
        created_at: new Date().toISOString(),
      },
      { access_token: 'tok', refresh_token: 'ref', token_type: 'bearer', expires_in: 1800 },
    );
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => [] }),
    );
  });

  it('requires explicit authorisation checkbox before enabling scan button', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <NetworkScannerPage />
      </QueryClientProvider>,
    );

    const runBtn = screen.getByRole('button', { name: /Run Authorised Scan/i });
    expect(runBtn).toBeDisabled();

    fireEvent.click(screen.getByLabelText(/I confirm explicit authorisation/i));
    expect(runBtn).toBeEnabled();
  });
});
