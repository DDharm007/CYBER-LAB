import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileBarChart2, FileText } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Badge,
  Button,
  DataTable,
  EmptyState,
  Input,
  Panel,
  Select,
  type ColumnDef,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
type ReportFormat = 'pdf' | 'json' | 'csv' | 'markdown';
type ReportType = 'executive' | 'threats' | 'vulnerabilities' | 'incidents' | 'scans';

interface UnifiedFinding {
  id: string;
  kind: string;
  source_tool: string;
  title: string;
  severity: Severity;
  status: string;
  target: string;
  timestamp: string;
}

interface ReportSummary {
  id: string;
  title: string;
  report_type: ReportType;
  format: ReportFormat;
  source_tool: string | null;
  created_at: string;
  summary: {
    total_scans?: number;
    total_security_events?: number;
    total_detected_threats?: number;
    total_vulnerabilities?: number;
    total_incidents?: number;
    included_findings?: number;
  };
}

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#F06A72',
  high: '#E6AD58',
  medium: '#8B7CFF',
  low: '#36C991',
  info: '#9297A5',
};

const SEVERITY_TONE: Record<Severity, 'critical' | 'warning' | 'accent' | 'success' | 'neutral'> = {
  critical: 'critical',
  high: 'warning',
  medium: 'accent',
  low: 'success',
  info: 'neutral',
};

async function downloadReportFile(report: ReportSummary, formatOverride?: ReportFormat) {
  const fmt = formatOverride ?? report.format;
  const token = useAuthStore.getState().accessToken;
  const res = await fetch(`/api/v1/reports/${report.id}/download?format=${fmt}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
  });
  if (!res.ok) {
    throw new Error(`Download failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const ext = fmt === 'markdown' ? 'md' : fmt;
  const slug = report.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `${slug || 'cyberlab-report'}.${ext}`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function ReportsAnalyticsPage() {
  const queryClient = useQueryClient();
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [toolFilter, setToolFilter] = useState<string>('all');

  const [title, setTitle] = useState('Executive Security Summary');
  const [reportType, setReportType] = useState<ReportType>('executive');
  const [format, setFormat] = useState<ReportFormat>('pdf');
  const [reportSeverity, setReportSeverity] = useState<string>('all');

  const findingsQuery = useQuery({
    queryKey: ['platform-findings'],
    queryFn: () => apiRequest<UnifiedFinding[]>('/platform/findings?limit=250'),
  });

  const reportsQuery = useQuery({
    queryKey: ['platform-reports'],
    queryFn: () => apiRequest<ReportSummary[]>('/reports?limit=50'),
  });

  const findings = useMemo(() => findingsQuery.data ?? [], [findingsQuery.data]);

  const availableTools = useMemo(() => {
    const set = new Set<string>();
    for (const f of findings) set.add(f.source_tool);
    return Array.from(set).sort();
  }, [findings]);

  const filteredFindings = useMemo(
    () =>
      findings.filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
        if (toolFilter !== 'all' && f.source_tool !== toolFilter) return false;
        return true;
      }),
    [findings, severityFilter, toolFilter],
  );

  const severityChartData = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const f of filteredFindings) {
      counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    }
    return (['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((name) => ({
      name: name.toUpperCase(),
      key: name,
      count: counts[name],
    }));
  }, [filteredFindings]);

  const toolChartData = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of filteredFindings) {
      map.set(f.source_tool, (map.get(f.source_tool) ?? 0) + 1);
    }
    return Array.from(map.entries())
      .map(([tool, count]) => ({ tool, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);
  }, [filteredFindings]);

  const generateMutation = useMutation({
    mutationFn: () =>
      apiRequest<ReportSummary>('/reports/generate', {
        method: 'POST',
        body: {
          title: title.trim(),
          report_type: reportType,
          format,
          severity_filter: reportSeverity === 'all' ? null : reportSeverity,
        },
      }),
    onSuccess: (created) => {
      toast.success('Report generated', `${created.title} (${created.format.toUpperCase()})`);
      void queryClient.invalidateQueries({ queryKey: ['platform-reports'] });
    },
    onError: (err) => {
      toast.critical(
        'Failed to generate report',
        err instanceof ApiError ? err.message : undefined,
      );
    },
  });

  const handleDownload = async (report: ReportSummary, fmt?: ReportFormat) => {
    try {
      await downloadReportFile(report, fmt);
      toast.success('Download started', `${report.title}.${(fmt ?? report.format) === 'markdown' ? 'md' : (fmt ?? report.format)}`);
    } catch (err) {
      toast.critical(
        'Download failed',
        err instanceof Error ? err.message : 'Unable to download report.',
      );
    }
  };

  const findingColumns: ColumnDef<UnifiedFinding>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (f) => <Badge tone={SEVERITY_TONE[f.severity] ?? 'neutral'}>{f.severity}</Badge>,
    },
    { key: 'kind', header: 'Kind', monospace: true, render: (f) => f.kind },
    { key: 'tool', header: 'Source Tool', monospace: true, render: (f) => f.source_tool },
    { key: 'target', header: 'Target', monospace: true, render: (f) => f.target },
    { key: 'title', header: 'Finding', render: (f) => f.title },
    { key: 'status', header: 'Status', render: (f) => <Badge tone="neutral">{f.status}</Badge> },
    {
      key: 'time',
      header: 'Detected',
      monospace: true,
      render: (f) => new Date(f.timestamp).toLocaleString(),
    },
  ];

  const reportColumns: ColumnDef<ReportSummary>[] = [
    { key: 'title', header: 'Report Title', render: (r) => r.title },
    { key: 'type', header: 'Scope', monospace: true, render: (r) => r.report_type },
    {
      key: 'format',
      header: 'Format',
      render: (r) => <Badge tone="accent">{r.format.toUpperCase()}</Badge>,
    },
    {
      key: 'findings',
      header: 'Findings',
      monospace: true,
      render: (r) => r.summary?.included_findings ?? 0,
    },
    {
      key: 'created',
      header: 'Generated',
      monospace: true,
      render: (r) => new Date(r.created_at).toLocaleString(),
    },
    {
      key: 'actions',
      header: 'Export',
      align: 'right',
      render: (r) => (
        <div className="flex items-center justify-end gap-1.5">
          {(['pdf', 'json', 'csv', 'markdown'] as ReportFormat[]).map((fmt) => (
            <Button
              key={fmt}
              size="sm"
              variant={fmt === r.format ? 'primary' : 'secondary'}
              onClick={() => void handleDownload(r, fmt)}
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              {fmt === 'markdown' ? 'MD' : fmt.toUpperCase()}
            </Button>
          ))}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">CROSS-TOOL INTELLIGENCE</div>
        <h1 className="text-xl font-semibold text-primary">Reports &amp; Analytics</h1>
        <p className="text-sm text-secondary mt-1">
          Live database-backed security visualisations, unified finding filters, and multi-format
          report generation (PDF, JSON, CSV, Markdown).
        </p>
      </div>

      {/* Filters */}
      <Panel title="Cross-Tool Filters" subtitle="Filters apply to charts and the unified findings table.">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <Select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            options={[
              { value: 'all', label: 'All Severities' },
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
              { value: 'info', label: 'Info' },
            ]}
          />
          <Select
            aria-label="Filter by source tool"
            value={toolFilter}
            onChange={(e) => setToolFilter(e.target.value)}
            options={[
              { value: 'all', label: 'All Source Tools' },
              ...availableTools.map((t) => ({ value: t, label: t })),
            ]}
          />
          <div className="flex items-center text-xs font-mono text-secondary px-2">
            {filteredFindings.length} matching findings
          </div>
        </div>
      </Panel>

      {/* Analytics Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title="Findings by Severity" subtitle="Derived directly from stored tool findings.">
          {filteredFindings.length === 0 ? (
            <EmptyState
              icon={<FileBarChart2 className="h-5 w-5" aria-hidden="true" />}
              title="No findings to chart"
              description="Run scans, log analysis, phishing checks, or vulnerability assessments to populate analytics."
            />
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData}>
                  <CartesianGrid stroke="#272A35" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="name" stroke="#9297A5" fontSize={11} />
                  <YAxis stroke="#9297A5" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#171A24',
                      borderColor: '#272A35',
                      fontSize: '12px',
                      color: '#F1F2F6',
                    }}
                  />
                  <Bar dataKey="count" radius={[2, 2, 0, 0]}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>

        <Panel title="Findings by Source Tool" subtitle="Volume across active CYBER//LAB engines.">
          {toolChartData.length === 0 ? (
            <EmptyState
              icon={<FileBarChart2 className="h-5 w-5" aria-hidden="true" />}
              title="No tool volume recorded"
              description="Cross-tool distribution appears once engines record real detections."
            />
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={toolChartData} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid stroke="#272A35" strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" stroke="#9297A5" fontSize={11} allowDecimals={false} />
                  <YAxis type="category" dataKey="tool" stroke="#9297A5" fontSize={11} width={130} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#171A24',
                      borderColor: '#272A35',
                      fontSize: '12px',
                      color: '#F1F2F6',
                    }}
                  />
                  <Bar dataKey="count" fill="#8B7CFF" radius={[0, 2, 2, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>
      </div>

      {/* Report Generator */}
      <Panel
        title="Generate Security Report"
        subtitle="Snapshots current live database records into a persistent downloadable report."
      >
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
          <div className="lg:col-span-2">
            <label htmlFor="report-title" className="block text-[11px] font-mono text-secondary mb-1">
              REPORT TITLE
            </label>
            <Input
              id="report-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Executive Security Summary"
            />
          </div>
          <div>
            <label htmlFor="report-type" className="block text-[11px] font-mono text-secondary mb-1">
              SCOPE
            </label>
            <Select
              id="report-type"
              value={reportType}
              onChange={(e) => setReportType(e.target.value as ReportType)}
              options={[
                { value: 'executive', label: 'Executive (All)' },
                { value: 'threats', label: 'Threats' },
                { value: 'vulnerabilities', label: 'Vulnerabilities' },
                { value: 'incidents', label: 'Incidents' },
                { value: 'scans', label: 'Scan Findings' },
              ]}
            />
          </div>
          <div>
            <label htmlFor="report-format" className="block text-[11px] font-mono text-secondary mb-1">
              PRIMARY FORMAT
            </label>
            <Select
              id="report-format"
              value={format}
              onChange={(e) => setFormat(e.target.value as ReportFormat)}
              options={[
                { value: 'pdf', label: 'PDF' },
                { value: 'json', label: 'JSON' },
                { value: 'csv', label: 'CSV' },
                { value: 'markdown', label: 'Markdown' },
              ]}
            />
          </div>
          <div>
            <label htmlFor="report-severity" className="block text-[11px] font-mono text-secondary mb-1">
              SEVERITY
            </label>
            <Select
              id="report-severity"
              value={reportSeverity}
              onChange={(e) => setReportSeverity(e.target.value)}
              options={[
                { value: 'all', label: 'All' },
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
              ]}
            />
          </div>
        </div>
        <div className="mt-3 flex justify-end">
          <Button
            onClick={() => generateMutation.mutate()}
            loading={generateMutation.isPending}
            disabled={title.trim().length < 3}
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            Generate Report
          </Button>
        </div>
      </Panel>

      {/* Report Archive */}
      <Panel title="Report Archive" noPadding>
        <DataTable
          columns={reportColumns}
          rows={reportsQuery.data ?? []}
          rowKey={(r) => r.id}
          loading={reportsQuery.isLoading}
          emptyTitle="No reports generated yet"
          emptyDescription="Generate an executive or scoped report above to archive and export it."
        />
      </Panel>

      {/* Unified Findings */}
      <Panel title="Unified Cross-Tool Findings" noPadding>
        <DataTable
          columns={findingColumns}
          rows={filteredFindings}
          rowKey={(f) => f.id}
          loading={findingsQuery.isLoading}
          emptyTitle="No findings match filters"
          emptyDescription="Adjust severity/tool filters or execute security analyses to populate findings."
        />
      </Panel>
    </div>
  );
}
