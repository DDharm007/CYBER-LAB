import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  Button,
  CopyButton,
  DataTable,
  EmptyState,
  SeverityBadge,
  ToastViewport,
} from '@/components/ui';
import { useToastStore } from '@/stores/toastStore';

describe('UI design system components', () => {
  beforeEach(() => {
    useToastStore.getState().clear();
  });

  it('renders Button loading state and disables interaction', () => {
    const onClick = vi.fn();
    render(
      <Button loading onClick={onClick}>
        Run Scan
      </Button>,
    );
    const btn = screen.getByRole('button', { name: 'Run Scan' });
    expect(btn).toBeDisabled();
    fireEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();
  });

  it('renders SeverityBadge labels', () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
  });

  it('renders DataTable empty state and rows', () => {
    const { rerender } = render(
      <DataTable
        columns={[{ key: 'ip', header: 'IP', render: (r: { id: string; ip: string }) => r.ip }]}
        rows={[]}
        rowKey={(r) => r.id}
        emptyTitle="No hosts"
        emptyDescription="Start a scan to populate hosts."
      />,
    );
    expect(screen.getByText('No hosts')).toBeInTheDocument();

    rerender(
      <DataTable
        columns={[{ key: 'ip', header: 'IP', monospace: true, render: (r: { id: string; ip: string }) => r.ip }]}
        rows={[{ id: '1', ip: '192.168.1.10' }]}
        rowKey={(r) => r.id}
      />,
    );
    expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
  });

  it('copies value to clipboard via CopyButton', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<CopyButton value="sha256:abc123" />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(writeText).toHaveBeenCalledWith('sha256:abc123');
    expect(await screen.findByText('Copied')).toBeInTheDocument();
  });

  it('renders EmptyState and ToastViewport notifications', () => {
    render(
      <>
        <EmptyState title="Empty queue" description="No active incidents." />
        <ToastViewport />
      </>,
    );
    expect(screen.getByText('Empty queue')).toBeInTheDocument();

    act(() => {
      useToastStore.getState().push({
        title: 'Scan completed',
        description: 'Target 127.0.0.1 processed',
        variant: 'success',
        durationMs: 0,
      });
    });

    expect(screen.getByText('Scan completed')).toBeInTheDocument();
  });
});
