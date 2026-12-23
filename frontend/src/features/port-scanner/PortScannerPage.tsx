import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Play, TerminalSquare } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  Checkbox,
  CopyButton,
  DataTable,
  Input,
  Panel,
  ProgressBar,
  StatMetric,
  type ColumnDef,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

interface PortJobResult {
  host: string;
  port: number;
  protocol: string;
  state: string;
  service: string | null;
  banner: string | null;
  latency_ms: number | null;
  severity: string;
}

interface PortJobResponse {
  id: string;
  target: string;
  status: string;
  total_ports: number;
  completed_ports: number;
  progress_pct: number;
  open_count: number;
  closed_count: number;
  filtered_count: number;
  concurrency: number;
  timeout_ms: number;
  rate_delay_ms: number;
  duration_ms: number;
  results: PortJobResult[];
}

interface PortJobSummary {
  id: string;
  status: string;
  target: string;
  open_count: number;
  total_ports: number;
  duration_ms: number;
  created_at: string;
}

export function PortScannerPage() {
  const queryClient = useQueryClient();
  const canExecute = useAuthStore((s) => s.hasPermission('scans:execute'));

  const [host, setHost] = useState('127.0.0.1');
  const [ports, setPorts] = useState('22,80,443,3306,5432,6379,8000,8080');
  const [concurrency, setConcurrency] = useState('50');
  const [timeoutMs, setTimeoutMs] = useState('500');
  const [rateDelayMs, setRateDelayMs] = useState('0');
  const [grabBanner, setGrabBanner] = useState(true);
  const [authorized, setAuthorized] = useState(false);
  const [activeJob, setActiveJob] = useState<PortJobResponse | null>(null);

  const jobsQuery = useQuery({
    queryKey: ['portscan-jobs'],
    queryFn: () => apiRequest<PortJobSummary[]>('/tools/port-scanner/jobs'),
  });

  const runMutation = useMutation({
    mutationFn: () =>
      apiRequest<PortJobResponse>('/tools/port-scanner/jobs', {
        method: 'POST',
        body: {
          host: host.trim(),
          ports: ports.trim(),
          concurrency: Number(concurrency) || 50,
          timeout_ms: Number(timeoutMs) || 500,
          rate_delay_ms: Number(rateDelayMs) || 0,
          grab_banner: grabBanner,
          authorization_confirmed: authorized,
        },
      }),
    onSuccess: (data) => {
      setActiveJob(data);
      toast.success('Port scan finished', `${data.open_count} open port(s) on ${data.target}`);
      void queryClient.invalidateQueries({ queryKey: ['portscan-jobs'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Port scan failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const handleLoadJob = async (id: string) => {
    try {
      const detail = await apiRequest<PortJobResponse>(`/tools/port-scanner/jobs/${id}`);
      setActiveJob(detail);
    } catch (err) {
      toast.critical('Failed to load job', err instanceof ApiError ? err.message : undefined);
    }
  };

  const handleExport = async (id: string, format: 'json' | 'csv') => {
    const token = useAuthStore.getState().accessToken;
    const res = await fetch(`/api/v1/tools/port-scanner/jobs/${id}/export?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      toast.critical('Export failed', `HTTP ${res.status}`);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `port-scan-${id}.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const resultColumns: ColumnDef<PortJobResult>[] = [
    { key: 'port', header: 'Port', monospace: true, render: (r) => `${r.port}/${r.protocol}` },
    {
      key: 'state',
      header: 'State',
      render: (r) => (
        <Badge tone={r.state === 'open' ? 'success' : r.state === 'closed' ? 'neutral' : 'warning'}>
          {r.state}
        </Badge>
      ),
    },
    { key: 'service', header: 'Service', monospace: true, render: (r) => r.service ?? 'unknown' },
    {
      key: 'banner',
      header: 'Banner',
      render: (r) =>
        r.banner ? (
          <div className="flex items-center gap-2">
            <code className="font-mono text-[11px] text-primary truncate max-w-[260px]">
              {r.banner}
            </code>
            <CopyButton value={r.banner} />
          </div>
        ) : (
          <span className="text-secondary">—</span>
        ),
    },
    {
      key: 'latency',
      header: 'Latency',
      monospace: true,
      align: 'right',
      render: (r) => (r.latency_ms != null ? `${r.latency_ms} ms` : '—'),
    },
  ];

  const historyColumns: ColumnDef<PortJobSummary>[] = [
    { key: 'target', header: 'Host', monospace: true, render: (j) => j.target },
    { key: 'status', header: 'Status', render: (j) => <Badge tone={j.status === 'completed' ? 'success' : 'warning'}>{j.status}</Badge> },
    { key: 'open', header: 'Open', monospace: true, align: 'right', render: (j) => j.open_count },
    { key: 'total', header: 'Ports', monospace: true, align: 'right', render: (j) => j.total_ports },
    { key: 'dur', header: 'Duration', monospace: true, align: 'right', render: (j) => `${j.duration_ms} ms` },
    { key: 'at', header: 'Started', monospace: true, render: (j) => new Date(j.created_at).toLocaleString() },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 09 · RECON &amp; ASSETS</div>
        <h1 className="text-xl font-semibold text-primary">Python Port Scanner</h1>
        <p className="text-sm text-secondary mt-1">
          Configurable asyncio port-level scanner with bounded concurrency, rate pacing, and banner capture.
        </p>
      </div>

      <Panel title="Scanner Configuration">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <Input label="Authorised Host IP" monospace value={host} onChange={(e) => setHost(e.target.value)} />
          <Input label="Concurrency (1–100)" type="number" min={1} max={100} value={concurrency} onChange={(e) => setConcurrency(e.target.value)} />
          <Input label="Timeout (ms)" type="number" min={100} max={3000} value={timeoutMs} onChange={(e) => setTimeoutMs(e.target.value)} />
          <Input label="Rate Delay (ms)" type="number" min={0} max={500} value={rateDelayMs} onChange={(e) => setRateDelayMs(e.target.value)} />
        </div>
        <div className="mt-3">
          <Input label="TCP Port Range (max 2048)" monospace value={ports} onChange={(e) => setPorts(e.target.value)} />
        </div>
        <div className="mt-4 pt-3 border-t border-edge flex flex-col gap-3">
          <Checkbox
            label="Attempt safe banner capture on open TCP ports"
            checked={grabBanner}
            onChange={(e) => setGrabBanner(e.target.checked)}
          />
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <Checkbox
              label="I confirm explicit authorisation to scan this host"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
            />
            <Button
              variant="primary"
              disabled={!canExecute || !authorized || !host.trim()}
              loading={runMutation.isPending}
              onClick={() => runMutation.mutate()}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Execute Port Scan
            </Button>
          </div>
        </div>
        {runMutation.isPending && (
          <div className="mt-4">
            <ProgressBar value={50} label="Executing bounded TCP probes..." />
          </div>
        )}
      </Panel>

      {activeJob && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatMetric label="Progress" value={`${activeJob.progress_pct}%`} subtext={`${activeJob.completed_ports}/${activeJob.total_ports} ports`} />
            <StatMetric label="Open" value={activeJob.open_count} tone="success" />
            <StatMetric label="Closed" value={activeJob.closed_count} />
            <StatMetric label="Duration" value={`${activeJob.duration_ms} ms`} icon={<TerminalSquare className="h-4 w-4 text-accent" aria-hidden="true" />} />
          </div>

          <Panel
            title={`Port Details — ${activeJob.target}`}
            actions={
              <div className="flex items-center gap-2">
                <Button size="sm" onClick={() => handleExport(activeJob.id, 'json')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  JSON
                </Button>
                <Button size="sm" onClick={() => handleExport(activeJob.id, 'csv')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  CSV
                </Button>
              </div>
            }
            noPadding
          >
            <DataTable
              columns={resultColumns}
              rows={activeJob.results}
              rowKey={(r) => `${r.host}:${r.port}`}
              emptyTitle="No port results"
              emptyDescription="Run a scan to inspect port-level states and banners."
            />
          </Panel>
        </>
      )}

      <Panel title="Job History" noPadding>
        <DataTable
          columns={historyColumns}
          rows={jobsQuery.data ?? []}
          rowKey={(j) => j.id}
          loading={jobsQuery.isLoading}
          onRowClick={(j) => void handleLoadJob(j.id)}
          emptyTitle="No port scan jobs yet"
          emptyDescription="Completed port scans are persisted here."
        />
      </Panel>
    </div>
  );
}
