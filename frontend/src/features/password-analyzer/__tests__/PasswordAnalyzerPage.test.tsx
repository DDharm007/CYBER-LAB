import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PasswordAnalyzerPage } from '@/features/password-analyzer/PasswordAnalyzerPage';

describe('PasswordAnalyzerPage', () => {
  it('displays privacy guarantee and renders analysis metrics', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          score: 12,
          strength: 'very_weak',
          length: 8,
          pool_size: 26,
          entropy_bits: 18,
          shannon_entropy_bits: 22,
          character_distribution: { lowercase: 8, uppercase: 0, digits: 0, symbols: 0 },
          crack_time_estimates: { fast_gpu_sha256: 'instant', hardened_argon2id: 'instant' },
          weaknesses: ['Matches a known common password in the local dictionary.'],
          suggestions: ['Avoid dictionary words and widely reused passwords.'],
          dictionary_match: true,
        }),
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <PasswordAnalyzerPage />
      </QueryClientProvider>,
    );

    expect(screen.getByText(/Privacy guarantee/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Candidate Password'), { target: { value: 'password' } });
    fireEvent.click(screen.getByRole('button', { name: /Analyze Strength/i }));

    expect(await screen.findByText('Very Weak')).toBeInTheDocument();
    expect(screen.getByText(/Matches a known common password/i)).toBeInTheDocument();
  });
});
