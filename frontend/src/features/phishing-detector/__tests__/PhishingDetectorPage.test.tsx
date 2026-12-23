import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PhishingDetectorPage } from '@/features/phishing-detector/PhishingDetectorPage';

describe('PhishingDetectorPage', () => {
  it('renders URL risk assessment without clickable anchor tags', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          id: 'p-1',
          normalized_url: 'http://paypa1.evil.xyz/login',
          hostname: 'paypa1.evil.xyz',
          risk_score: 72,
          risk_level: 'critical',
          ssrf_safe: true,
          ssrf_reason: 'Public IP',
          indicators: [
            {
              code: 'BRAND_IMPERSONATION',
              severity: 'high',
              weight: 28,
              title: "Potential 'paypal' brand impersonation",
              explanation: 'Lookalike hostname detected.',
            },
          ],
          redirects: [],
        }),
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { container } = render(
      <QueryClientProvider client={qc}>
        <PhishingDetectorPage />
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByLabelText('Suspicious URL'), {
      target: { value: 'http://paypa1.evil.xyz/login' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Inspect URL/i }));

    expect(await screen.findByText('CRITICAL')).toBeInTheDocument();
    expect(container.querySelectorAll('a').length).toBe(0);
  });
});
