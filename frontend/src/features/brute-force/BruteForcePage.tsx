import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  Badge,
  Button,
  DataTable,
  Input,
  Panel,
  SeverityBadge,
  StatMetric,
  Textarea,
  type ColumnDef,
  type SeverityLevel,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { toast } from '@/stores/toastStore';

interface DetectionRow {
  threat_id: string;
  pattern: string;
  severity: string;
  status: string;
  source_ip: string | null;
  target_account: string | null;
  attempt_count: number;
  distinct_accounts: number;
  description: string;
}

interface BruteForceResult {
  id: string;
  total_failures: number;
  suppressed_failures: number;
  unique_source_ips: number;
  unique_accounts: number;
  detection_count: number;
  detections: DetectionRow[];
  top_offenders: { ip: string; failures: number }[];
}

interface HistoryRow {
  id: string;
  label: string;
  total_failures: number;
  detection_count: number;
  unique_source_ips: number;
  created_at: string;
}

function toSeverity(sev: string): SeverityLevel {
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low') return sev;
  return 'info';
}

export function BruteForcePage() {
  const queryClient = useQueryClient();
  const [rawLogs, setRawLogs] = useState('');
  const [windowSeconds, setWindowSeconds] = useState('300');
  const [ipThreshold, setIpThreshold] = useState('5');
  const [sprayThreshold, setSprayThreshold] = useState('4');
  const [accountThreshold, setAccountThreshold] = useState('5');
  const [ignoreIps, setIgnoreIps] = useState('');
  const [result, setResult] = useState<BruteForceResult | null>(null);

  const historyQuery = useQuery({
    queryKey: ['bruteforce-history'],
    queryFn: () => apiRequest<HistoryRow[]>('/tools/brute-force/history'),
  });

  const analyzeMutation = useMutation({
    mutationFn: () =>
      apiRequest<BruteForceResult>('/tools/brute-force/analyze', {
        method: 'POST',
        body: {
          raw_logs: rawLogs,
          window_seconds: Number(windowSeconds) || 300,
          ip_threshold: Number(ipThreshold) || 5,
          spray_threshold: Number(sprayThreshold) || 4,
          account_threshold: Number(accountThreshold) || 5,
          ignore_ips: ignoreIps
            .split(',')
            .map((ip) => ip.trim())
            .filter(Boolean),
        },
      }),
    onSuccess: (data) => {
      setResult(data);
      toast.success('Analysis complete', `${data.detection_count} brute-force pattern(s) flagged`);
      void queryClient.invalidateQueries({ queryKey: ['bruteforce-history'] });
      void queryClient.invalidateQueries({ queryKey: ['siem-alerts'] });
    },
    onError: (err) => {
      toast.critical('Analysis failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const fpMutation = useMutation({
    mutationFn: (threatId: string) =>
      apiRequest<{ id: string; status: string }>(
        `/tools/brute-force/alerts/${threatId}/false-positive`,
        { method: 'PATCH' },
      ),
    onSuccess: (updated) => {
      setResult((prev) =>
        prev
          ? {
              ...prev,
              detections: prev.detections.map((d) =>
                d.threat_id === updated.id ? { ...d, status: 'false_positive' } : d,
              ),
            }
          : prev,
      );
      toast.info('Marked false positive');
    },
  });

  const detectionColumns: ColumnDef<DetectionRow>[] = [
    { key: 'sev', header: 'Severity', render: (d) => <SeverityBadge severity={toSeverity(d.severity)} /> },
    { key: 'pattern', header: 'Pattern', monospace: true, render: (d) => d.pattern },
    { key: 'target', header: 'IP / Account', monospace: true, render: (d) => d.source_ip ?? d.target_account ?? '—' },
    { key: 'attempts', header: 'Attempts', monospace: true, align: 'right', render: (d) => d.attempt_count },
    { key: 'desc', header: 'Detail', render: (d) => d.description },
    {
      key: 'actions',
      header: 'Status',
      align: 'right',
      render: (d) =>
        d.status === 'false_positive' ? (
          <Badge tone="neutral">false_positive</Badge>
        ) : (
          <Button size="sm" onClick={() => fpMutation.mutate(d.threat_id)}>
            Mark False Positive
          </Button>
        ),
    },
  ];

  const historyColumns: ColumnDef<HistoryRow>[] = [
    { key: 'label', header: 'Label', monospace: true, render: (h) => h.label },
    { key: 'fail', header: 'Failures', monospace: true, align: 'right', render: (h) => h.total_failures },
    { key: 'det', header: 'Detections', monospace: true, align: 'right', render: (h) => h.detection_count },
    { key: 'ips', header: 'Unique IPs', monospace: true, align: 'right', render: (h) => h.unique_source_ips },
    { key: 'at', header: 'Analyzed', monospace: true, render: (h) => new Date(h.created_at).toLocaleString() },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 07 · DETECTION &amp; FORENSICS</div>
        <h1 className="text-xl font-semibold text-primary">Brute-Force Detector</h1>
        <p className="text-sm text-secondary mt-1">
          Defensive sliding-window authentication log analysis for credential stuffing, spraying, and distributed targeting.
        </p>
      </div>

      <Panel title="Detection Thresholds & Authentication Logs">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-3">
          <Input label="Window (sec)" type="number" min={30} max={86400} value={windowSeconds} onChange={(e) => setWindowSeconds(e.target.value)} />
          <Input label="IP Threshold" type="number" min={2} value={ipThreshold} onChange={(e) => setIpThreshold(e.target.value)} />
          <Input label="Spray Accounts" type="number" min={2} value={sprayThreshold} onChange={(e) => setSprayThreshold(e.target.value)} />
          <Input label="Account Threshold" type="number" min={2} value={accountThreshold} onChange={(e) => setAccountThreshold(e.target.value)} />
          <Input label="Ignore IPs" monospace value={ignoreIps} onChange={(e) => setIgnoreIps(e.target.value)} placeholder="127.0.0.1" />
        </div>
        <Textarea
          label="Authentication Logs (Syslog/SSH or JSONL)"
          monospace
          className="min-h-[140px]"
          value={rawLogs}
          onChange={(e) => setRawLogs(e.target.value)}
          placeholder="Dec 23 12:00:01 web sshd[12]: Failed password for root from 10.2.2.2 port 22 ssh2"
        />
        <div className="flex justify-end mt-3">
          <Button
            variant="primary"
            disabled={!rawLogs.trim()}
            loading={analyzeMutation.isPending}
            onClick={() => analyzeMutation.mutate()}
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Run Detection
          </Button>
        </div>
      </Panel>

      {result && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatMetric label="Failures Analyzed" value={result.total_failures} subtext={`Suppressed: ${result.suppressed_failures}`} />
            <StatMetric label="Detections" value={result.detection_count} tone={result.detection_count > 0 ? 'critical' : 'success'} />
            <StatMetric label="Source IPs" value={result.unique_source_ips} />
            <StatMetric label="Targeted Accounts" value={result.unique_accounts} />
          </div>

          {result.top_offenders.length > 0 && (
            <Panel title="Top Offending Source IPs">
              <div className="h-[180px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.top_offenders}>
                    <XAxis dataKey="ip" tick={{ fill: '#9297A5', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#272A35' }} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fill: '#9297A5', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#272A35' }} tickLine={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#101219', borderColor: '#272A35', fontSize: '12px', color: '#F1F2F6' }} />
                    <Bar dataKey="failures" fill="#F06A72" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          )}

          <Panel title="Detected Brute-Force Patterns" noPadding>
            <DataTable
              columns={detectionColumns}
              rows={result.detections}
              rowKey={(d) => d.threat_id}
              emptyTitle="No brute-force patterns detected"
              emptyDescription="No IP or account exceeded the configured sliding-window thresholds."
            />
          </Panel>
        </>
      )}

      <Panel title="Analysis History" noPadding>
        <DataTable
          columns={historyColumns}
          rows={historyQuery.data ?? []}
          rowKey={(h) => h.id}
          loading={historyQuery.isLoading}
          emptyTitle="No brute-force analyses yet"
          emptyDescription="Paste authorised auth logs above to start analysis."
        />
      </Panel>
    </div>
  );
}
