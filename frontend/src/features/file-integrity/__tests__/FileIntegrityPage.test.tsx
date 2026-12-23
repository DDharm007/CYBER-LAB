import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FileIntegrityPage } from '@/features/file-integrity/FileIntegrityPage';

describe('FileIntegrityPage', () => {
  it('creates a SHA-256 baseline and enables verification', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
        if (init?.method === 'POST') {
          return {
            ok: true,
            status: 201,
            json: async () => ({
              baseline_name: 'cfg-base',
              file_count: 3,
              engine_used: 'python-streaming-fallback',
            }),
          };
        }
        return { ok: true, status: 200, json: async () => [] };
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <FileIntegrityPage />
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByLabelText('Baseline Name'), { target: { value: 'cfg-base' } });
    fireEvent.change(screen.getByLabelText('Authorised Directory Path'), {
      target: { value: '/srv/app/config' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Generate Baseline/i }));

    expect(await screen.findByText('Verify Baseline — cfg-base')).toBeInTheDocument();
  });
});
