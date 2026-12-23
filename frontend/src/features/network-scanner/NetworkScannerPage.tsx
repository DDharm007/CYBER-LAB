import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Play, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  Checkbox,
  DataTable,
  Input,
  Panel,
  ProgressBar,
  Select,
  SeverityBadge,
  StatMetric,
  type ColumnDef,
  type SeverityLevel,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

interface PortResult {
  host: string;
  port: number;
  protocol: string;
  state: string;
  service: string | null;
  latency_ms: number | null;
  severity: string;
}

interface ScanResponse {
  id: string;
  target: string;
  status: string;
  engine_used: string;
  host_count: number;
  open_count: number;
  closed_count: number;
  filtered_count: number;
  duration_ms: number;
  results: PortResult[];
  created_at: string;
}

interface ScanSummary {
  id: string;
  status: string;
  target: string | null;
  engine_used: string | null;
  open_count: number;
  total_checked: number;
  created_at: string;
}

const PORT_PRESETS: Record<string, string> = {
  top: '21,22,25,53,80,443,445,3306,3389,5432,6379,8080',
  web: '80,443,8000,8080,8443',
  infra: '22,53,123,445,3389,5432,6379',
};

function stateTone(state: string) {
  if (state === 'open') return 'success';
  if (state === 'closed') return 'neutral';
  return 'warning';
}

export function NetworkScannerPage() {
  const queryClient = useQueryClient();
  const canExecute = useAuthStore((s) => s.hasPermission('scans:execute'));

  const [target, setTarget] = useState('127.0.0.1');
  const [preset, setPreset] = useState('top');
  const [ports, setPorts] = useState(PORT_PRESETS.top);
  const [timeoutMs, setTimeoutMs] = useState('500');
  const [concurrency, setConcurrency] = useState('32');
  const [authorized, setAuthorized] = useState(false);
  const [stateFilter, setStateFilter] = useState('all');
  const [activeScan, setActiveScan] = useState<ScanResponse | null>(null);

  const historyQuery = useQuery({
    queryKey: ['network-scans'],
    queryFn: () => apiRequest<ScanSummary[]>('/tools/network-scanner/scans'),
  });

  const scanMutation = useMutation({
    mutationFn: () =>
      apiRequest<ScanResponse>('/tools/network-scanner/scan', {
        method: 'POST',
        body: {
          target: target.trim(),
          ports: ports.trim(),
          timeout_ms: Number(timeoutMs) || 500,
          concurrency: Number(concurrency) || 32,
          authorization_confirmed: authorized,
        },
      }),
    onSuccess: (data) => {
      setActiveScan(data);
      toast.success('Scan completed', `${data.open_count} open port(s) found on ${data.target}`);
      void queryClient.invalidateQueries({ queryKey: ['network-scans'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Scan rejected', err instanceof ApiError ? err.message : 'Request failed');
    },
  });

  const handleLoadHistory = async (scanId: string) => {
    try {
      const detail = await apiRequest<ScanResponse>(`/tools/network-scanner/scans/${scanId}`);
      setActiveScan(detail);
    } catch (err) {
      toast.critical('Failed to load scan', err instanceof ApiError ? err.message : undefined);
    }
  };

  const handleExport = async (scanId: string, format: 'json' | 'csv') => {
    const token = useAuthStore.getState().accessToken;
    const res = await fetch(
      `/api/v1/tools/network-scanner/scans/${scanId}/export?format=${format}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!res.ok) {
      toast.critical('Export failed', `HTTP ${res.status}`);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `network-scan-${scanId}.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const filteredResults = (activeScan?.results ?? []).filter(
    (r) => stateFilter === 'all' || r.state === stateFilter,
  );

  const resultColumns: ColumnDef<PortResult>[] = [
    { key: 'host', header: 'Host', monospace: true, render: (r) => r.host },
    { key: 'port', header: 'Port', monospace: true, render: (r) => `${r.port}/${r.protocol}` },
    { key: 'state', header: 'State', render: (r) => <Badge tone={stateTone(r.state)}>{r.state}</Badge> },
    { key: 'service', header: 'Service', monospace: true, render: (r) => r.service ?? 'unknown' },
    {
      key: 'latency',
      header: 'Latency',
      monospace: true,
      align: 'right',
      render: (r) => (r.latency_ms != null ? `${r.latency_ms} ms` : '—'),
    },
    {
      key: 'severity',
      header: 'Risk',
      render: (r) => <SeverityBadge severity={(r.severity as SeverityLevel) || 'info'} />,
    },
  ];

  const historyColumns: ColumnDef<ScanSummary>[] = [
    { key: 'target', header: 'Target', monospace: true, render: (s) => s.target ?? '—' },
    { key: 'engine', header: 'Engine', monospace: true, render: (s) => s.engine_used ?? '—' },
    { key: 'open', header: 'Open', monospace: true, align: 'right', render: (s) => s.open_count },
    { key: 'checked', header: 'Ports Checked', monospace: true, align: 'right', render: (s) => s.total_checked },
    { key: 'date', header: 'Completed', monospace: true, render: (s) => new Date(s.created_at).toLocaleString() },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 01 · RECON &amp; ASSETS</div>
        <h1 className="text-xl font-semibold text-primary">Network Scanner</h1>
        <p className="text-sm text-secondary mt-1">
          Authorised IP/CIDR discovery and rate-limited TCP service detection via Rust or Python engine.
        </p>
      </div>

      <Panel
        title="Scan Configuration"
        subtitle="Only targets within configured ALLOWED_SCAN_CIDRS are permitted; cloud metadata endpoints are blocked."
      >
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <Input
            label="Target IP or CIDR"
            monospace
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="127.0.0.1 or 192.168.1.0/24"
          />
          <Select
            label="Port Preset"
            value={preset}
            onChange={(e) => {
              setPreset(e.target.value);
              if (PORT_PRESETS[e.target.value]) setPorts(PORT_PRESETS[e.target.value]);
            }}
            options={[
              { value: 'top', label: 'Top Services' },
              { value: 'web', label: 'Web Ports' },
              { value: 'infra', label: 'Infrastructure' },
              { value: 'custom', label: 'Custom' },
            ]}
          />
          <Input
            label="Timeout (ms)"
            type="number"
            min={100}
            max={3000}
            value={timeoutMs}
            onChange={(e) => setTimeoutMs(e.target.value)}
          />
          <Input
            label="Concurrency (1–64)"
            type="number"
            min={1}
            max={64}
            value={concurrency}
            onChange={(e) => setConcurrency(e.target.value)}
          />
        </div>

        <div className="mt-3">
          <Input
            label="TCP Ports"
            monospace
            value={ports}
            onChange={(e) => {
              setPreset('custom');
              setPorts(e.target.value);
            }}
            placeholder="22,80,443,8000-8085"
          />
        </div>

        <div className="mt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-edge">
          <Checkbox
            label="I confirm explicit authorisation to scan this target"
            description="Unauthorised scanning of external or third-party infrastructure is prohibited."
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          <Button
            variant="primary"
            disabled={!canExecute || !authorized || !target.trim()}
            loading={scanMutation.isPending}
            onClick={() => scanMutation.mutate()}
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Run Authorised Scan
          </Button>
        </div>

        {scanMutation.isPending && (
          <div className="mt-4">
            <ProgressBar value={65} label="Scanning authorised target ports..." />
          </div>
        )}
      </Panel>

      {activeScan && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatMetric label="Hosts" value={activeScan.host_count} subtext={activeScan.target} />
            <StatMetric label="Open Ports" value={activeScan.open_count} tone="success" />
            <StatMetric label="Closed" value={activeScan.closed_count} />
            <StatMetric
              label="Duration"
              value={`${activeScan.duration_ms} ms`}
              subtext={activeScan.engine_used}
              icon={<ShieldCheck className="h-4 w-4 text-accent" aria-hidden="true" />}
            />
          </div>

          <Panel
            title={`Results — ${activeScan.target}`}
            subtitle={`Engine: ${activeScan.engine_used}`}
            actions={
              <div className="flex items-center gap-2">
                <Select
                  aria-label="Filter by port state"
                  value={stateFilter}
                  onChange={(e) => setStateFilter(e.target.value)}
                  options={[
                    { value: 'all', label: 'All states' },
                    { value: 'open', label: 'Open' },
                    { value: 'closed', label: 'Closed' },
                    { value: 'filtered', label: 'Filtered' },
                  ]}
                  className="h-7 text-xs w-28"
                />
                <Button size="sm" onClick={() => handleExport(activeScan.id, 'json')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  JSON
                </Button>
                <Button size="sm" onClick={() => handleExport(activeScan.id, 'csv')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  CSV
                </Button>
              </div>
            }
            noPadding
          >
            <DataTable
              columns={resultColumns}
              rows={filteredResults}
              rowKey={(r) => `${r.host}:${r.port}`}
              emptyTitle="No ports match filter"
              emptyDescription="Adjust the state filter to inspect additional scan results."
            />
          </Panel>
        </>
      )}

      <Panel title="Scan History" subtitle="Select a previous run to inspect or export results" noPadding>
        <DataTable
          columns={historyColumns}
          rows={historyQuery.data ?? []}
          rowKey={(s) => s.id}
          loading={historyQuery.isLoading}
          onRowClick={(row) => void handleLoadHistory(row.id)}
          emptyTitle="No network scans yet"
          emptyDescription="Completed authorised scans are persisted here for review and export."
        />
      </Panel>
    </div>
  );
}
