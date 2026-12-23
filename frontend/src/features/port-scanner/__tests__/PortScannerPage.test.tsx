import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PortScannerPage } from '@/features/port-scanner/PortScannerPage';
import { useAuthStore } from '@/stores/authStore';

describe('PortScannerPage', () => {
  beforeEach(() => {
    useAuthStore.getState().setSession(
      {
        id: 'u-1',
        email: 'op@cyberlab.example',
        username: 'op',
        role: 'analyst',
        permissions: ['scans:execute', 'scans:read', 'reports:export'],
        is_active: true,
        created_at: new Date().toISOString(),
      },
      { access_token: 'tok', refresh_token: 'ref', token_type: 'bearer', expires_in: 1800 },
    );
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => [] }));
  });

  it('requires authorisation confirmation before executing scan', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <PortScannerPage />
      </QueryClientProvider>,
    );

    const btn = screen.getByRole('button', { name: /Execute Port Scan/i });
    expect(btn).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I confirm explicit authorisation/i));
    expect(btn).toBeEnabled();
  });
});
