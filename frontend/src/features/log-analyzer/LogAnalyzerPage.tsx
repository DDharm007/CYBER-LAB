import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileSearch, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  Badge,
  Button,
  DataTable,
  Input,
  Panel,
  Select,
  SeverityBadge,
  StatMetric,
  Tabs,
  Textarea,
  type ColumnDef,
  type SeverityLevel,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

interface LogFinding {
  line_number: number | null;
  timestamp: string | null;
  rule_id: string;
  severity: string;
  description: string;
  source_ip: string | null;
  message: string;
}

interface LogAnalysisResult {
  id: string;
  source_name: string;
  detected_format: string;
  total_lines: number;
  parsed_lines: number;
  failed_logins: number;
  suspicious_events: number;
  unique_ips: number;
  top_ips: { ip: string; count: number }[];
  timeline: { bucket: string; count: number }[];
  findings: LogFinding[];
}

interface LogHistoryRow {
  id: string;
  source_name: string;
  detected_format: string;
  parsed_lines: number;
  suspicious_events: number;
  failed_logins: number;
  created_at: string;
}

type InputMode = 'upload' | 'paste' | 'history';

function toSeverity(sev: string): SeverityLevel {
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low') return sev;
  return 'info';
}

export function LogAnalyzerPage() {
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<InputMode>('upload');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [rawText, setRawText] = useState('');
  const [label, setLabel] = useState('pasted-auth.log');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [activeAnalysis, setActiveAnalysis] = useState<LogAnalysisResult | null>(null);

  const historyQuery = useQuery({
    queryKey: ['log-history'],
    queryFn: () => apiRequest<LogHistoryRow[]>('/tools/log-analyzer/history'),
    enabled: mode === 'history',
  });

  const analyzeMutation = useMutation({
    mutationFn: async () => {
      const form = new FormData();
      if (mode === 'upload' && selectedFile) {
        form.append('file', selectedFile);
        form.append('label', selectedFile.name);
      } else {
        form.append('raw_text', rawText);
        form.append('label', label.trim() || 'pasted.log');
      }
      return apiRequest<LogAnalysisResult>('/tools/log-analyzer/analyze', {
        method: 'POST',
        body: form,
      });
    },
    onSuccess: (data) => {
      setActiveAnalysis(data);
      toast.success('Log analysis complete', `${data.parsed_lines} lines parsed (${data.detected_format})`);
      void queryClient.invalidateQueries({ queryKey: ['log-history'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Log analysis failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const handleLoadHistory = async (id: string) => {
    try {
      const detail = await apiRequest<LogAnalysisResult>(`/tools/log-analyzer/analyses/${id}`);
      setActiveAnalysis(detail);
    } catch (err) {
      toast.critical('Failed to load analysis', err instanceof ApiError ? err.message : undefined);
    }
  };

  const handleExport = async (id: string, format: 'json' | 'csv') => {
    const token = useAuthStore.getState().accessToken;
    const res = await fetch(`/api/v1/tools/log-analyzer/analyses/${id}/export?format=${format}`, {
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
    link.download = `log-analysis-${id}.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    setSelectedFile(e.target.files?.[0] ?? null);
  };

  const filteredFindings = (activeAnalysis?.findings ?? []).filter((f) => {
    if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
    const term = searchTerm.trim().toLowerCase();
    if (!term) return true;
    return (
      f.rule_id.toLowerCase().includes(term) ||
      f.message.toLowerCase().includes(term) ||
      (f.source_ip ?? '').toLowerCase().includes(term)
    );
  });

  const findingColumns: ColumnDef<LogFinding>[] = [
    { key: 'line', header: 'Line', monospace: true, render: (f) => f.line_number ?? '—' },
    { key: 'sev', header: 'Severity', render: (f) => <SeverityBadge severity={toSeverity(f.severity)} /> },
    { key: 'rule', header: 'Rule', monospace: true, render: (f) => f.rule_id },
    { key: 'ip', header: 'Source IP', monospace: true, render: (f) => f.source_ip ?? '—' },
    {
      key: 'message',
      header: 'Message',
      render: (f) => <span className="font-mono text-[11px] block max-w-[440px] truncate">{f.message}</span>,
    },
  ];

  const historyColumns: ColumnDef<LogHistoryRow>[] = [
    { key: 'src', header: 'Source', monospace: true, render: (h) => h.source_name },
    { key: 'fmt', header: 'Format', render: (h) => <Badge tone="neutral">{h.detected_format}</Badge> },
    { key: 'lines', header: 'Lines', monospace: true, align: 'right', render: (h) => h.parsed_lines },
    { key: 'susp', header: 'Detections', monospace: true, align: 'right', render: (h) => h.suspicious_events },
    { key: 'failed', header: 'Failed Logins', monospace: true, align: 'right', render: (h) => h.failed_logins },
    { key: 'created', header: 'Analyzed', monospace: true, render: (h) => new Date(h.created_at).toLocaleString() },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 04 · DETECTION &amp; FORENSICS</div>
        <h1 className="text-xl font-semibold text-primary">Log Analyzer</h1>
        <p className="text-sm text-secondary mt-1">
          Streaming parser for Syslog, Nginx/Apache combined, JSONL, and generic logs with anomaly detection.
        </p>
      </div>

      <Tabs
        value={mode}
        onChange={setMode}
        options={[
          { value: 'upload', label: 'File Upload' },
          { value: 'paste', label: 'Paste Raw Logs' },
          { value: 'history', label: 'History' },
        ]}
      />

      {mode === 'upload' && (
        <Panel title="Upload Authorised Log File" subtitle="Chunked streaming read capped at configured MAX_UPLOAD_BYTES (10 MB default).">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <label className="flex items-center gap-3 px-4 py-3 border border-dashed border-edge rounded bg-canvas cursor-pointer hover:border-accent/60 transition-colors flex-1">
              <Upload className="h-4 w-4 text-accent shrink-0" aria-hidden="true" />
              <div className="text-xs">
                <div className="text-primary font-medium">
                  {selectedFile ? selectedFile.name : 'Choose a .log, .txt, or .jsonl file'}
                </div>
                <div className="text-secondary mt-0.5">
                  {selectedFile ? `${Math.round(selectedFile.size / 1024)} KB selected` : 'Supports Syslog, Nginx, Apache, JSONL'}
                </div>
              </div>
              <input
                type="file"
                accept=".log,.txt,.json,.jsonl,.csv"
                onChange={handleFileChange}
                className="sr-only"
                aria-label="Log file"
              />
            </label>
            <Button
              variant="primary"
              disabled={!selectedFile}
              loading={analyzeMutation.isPending}
              onClick={() => analyzeMutation.mutate()}
            >
              <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
              Analyze Log
            </Button>
          </div>
        </Panel>
      )}

      {mode === 'paste' && (
        <Panel title="Paste Raw Log Excerpt">
          <div className="space-y-3">
            <Input
              label="Analysis Label"
              monospace
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
            <Textarea
              label="Log Lines"
              monospace
              className="min-h-[160px]"
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder={'Dec 23 10:00:01 web01 sshd[12]: Failed password for root from 192.168.1.99 port 22 ssh2'}
            />
            <div className="flex justify-end">
              <Button
                variant="primary"
                disabled={!rawText.trim()}
                loading={analyzeMutation.isPending}
                onClick={() => analyzeMutation.mutate()}
              >
                <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
                Analyze Text
              </Button>
            </div>
          </div>
        </Panel>
      )}

      {mode === 'history' && (
        <Panel title="Analysis History" noPadding>
          <DataTable
            columns={historyColumns}
            rows={historyQuery.data ?? []}
            rowKey={(h) => h.id}
            loading={historyQuery.isLoading}
            onRowClick={(row) => void handleLoadHistory(row.id)}
            emptyTitle="No log analyses yet"
            emptyDescription="Upload or paste logs to build analysis history."
          />
        </Panel>
      )}

      {activeAnalysis && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatMetric
              label="Parsed Lines"
              value={activeAnalysis.parsed_lines}
              subtext={`Format: ${activeAnalysis.detected_format}`}
            />
            <StatMetric
              label="Suspicious Events"
              value={activeAnalysis.suspicious_events}
              tone={activeAnalysis.suspicious_events > 0 ? 'critical' : 'success'}
            />
            <StatMetric
              label="Failed Logins"
              value={activeAnalysis.failed_logins}
              tone={activeAnalysis.failed_logins > 0 ? 'warning' : 'default'}
            />
            <StatMetric label="Unique IPs" value={activeAnalysis.unique_ips} />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Panel title="Event Timeline" subtitle="Line volume by UTC hour bucket" className="lg:col-span-2">
              <div className="h-[220px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={activeAnalysis.timeline}>
                    <XAxis
                      dataKey="bucket"
                      tick={{ fill: '#9297A5', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                      axisLine={{ stroke: '#272A35' }}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: '#9297A5', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      axisLine={{ stroke: '#272A35' }}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#101219',
                        borderColor: '#272A35',
                        fontSize: '12px',
                        color: '#F1F2F6',
                      }}
                    />
                    <Bar dataKey="count" fill="#8B7CFF" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Top Source IPs" noPadding>
              <DataTable
                columns={[
                  { key: 'ip', header: 'IP Address', monospace: true, render: (r: { ip: string; count: number }) => r.ip },
                  { key: 'cnt', header: 'Hits', monospace: true, align: 'right', render: (r: { ip: string; count: number }) => r.count },
                ]}
                rows={activeAnalysis.top_ips}
                rowKey={(r) => r.ip}
                emptyTitle="No IPs extracted"
                emptyDescription="No IPv4 addresses were found in this log."
              />
            </Panel>
          </div>

          <Panel
            title={`Findings — ${activeAnalysis.source_name}`}
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  aria-label="Filter findings"
                  placeholder="Search rule, IP, text..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="h-7 text-xs w-44"
                />
                <Select
                  aria-label="Severity filter"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  options={[
                    { value: 'all', label: 'All severities' },
                    { value: 'high', label: 'High' },
                    { value: 'medium', label: 'Medium' },
                  ]}
                  className="h-7 text-xs w-32"
                />
                <Button size="sm" onClick={() => handleExport(activeAnalysis.id, 'json')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  JSON
                </Button>
                <Button size="sm" onClick={() => handleExport(activeAnalysis.id, 'csv')}>
                  <Download className="h-3 w-3" aria-hidden="true" />
                  CSV
                </Button>
              </div>
            }
            noPadding
          >
            <DataTable
              columns={findingColumns}
              rows={filteredFindings}
              rowKey={(f, ) => `${f.line_number}-${f.rule_id}`}
              emptyTitle="No matching detections"
              emptyDescription="No log lines matched the current search and severity filters."
            />
          </Panel>
        </div>
      )}
    </div>
  );
}
