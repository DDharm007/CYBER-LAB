import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SettingsPage } from '@/pages/SettingsPage';
import { useAuthStore } from '@/stores/authStore';

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = String(input);
  if (url.includes('/auth/sessions')) {
    return {
      ok: true,
      status: 200,
      json: async () => [
        {
          id: 'sess-1',
          ip_address: '127.0.0.1',
          user_agent: 'Vitest/Browser',
          created_at: '2026-12-23T10:00:00Z',
          expires_at: '2026-12-30T10:00:00Z',
          revoked_at: null,
          is_active: true,
        },
      ],
    };
  }
  if (url.includes('/admin/users')) {
    return {
      ok: true,
      status: 200,
      json: async () => [
        {
          id: 'u-1',
          email: 'admin@cyberlab.example',
          username: 'ops_admin',
          role: 'admin',
          permissions: ['dashboard:read', 'users:manage'],
          is_active: true,
          created_at: '2026-12-01T00:00:00Z',
        },
      ],
    };
  }
  return {
    ok: true,
    status: 200,
    json: async () => [
      {
        id: 'aud-1',
        action: 'auth.login',
        status: 'success',
        user_id: 'u-1',
        resource_type: 'session',
        ip_address: '127.0.0.1',
        created_at: '2026-12-23T10:00:00Z',
      },
    ],
  };
});

vi.stubGlobal('fetch', fetchMock);

describe('SettingsPage', () => {
  beforeEach(() => {
    useAuthStore.setState({
      user: {
        id: 'u-1',
        email: 'admin@cyberlab.example',
        username: 'ops_admin',
        role: 'admin',
        permissions: ['dashboard:read', 'users:manage', 'audit:read'],
        is_active: true,
        created_at: '2026-12-01T00:00:00Z',
      },
      accessToken: 'tok',
      refreshToken: 'ref',
    });
  });

  it('renders profile identity and switches across sessions, users, and audit tabs', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <SettingsPage />
      </QueryClientProvider>,
    );

    expect(screen.getByText('ops_admin')).toBeInTheDocument();
    expect(screen.getByText('admin@cyberlab.example')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Sessions' }));
    expect(await screen.findByText('Vitest/Browser')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Users & Roles' }));
    expect(await screen.findByText('ops_admin')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Audit Logs' }));
    expect(await screen.findByText('auth.login')).toBeInTheDocument();
  });
});
