import { useQuery } from '@tanstack/react-query';
import { Activity, Radar, ShieldAlert, Siren } from 'lucide-react';
import { Link } from 'react-router-dom';
import {
  Badge,
  DataTable,
  EmptyState,
  Panel,
  SeverityBadge,
  StatMetric,
  type ColumnDef,
  type SeverityLevel,
} from '@/components/ui';
import { SeverityChart, type SeverityBucket } from '@/features/dashboard/SeverityChart';
import { ToolStatusGrid, type ToolStatusItem } from '@/features/dashboard/ToolStatusGrid';
import { apiRequest } from '@/lib/api';

interface OverviewResponse {
  metrics: {
    total_scans: number;
    open_threats: number;
    vulnerability_findings: number;
    active_incidents: number;
    total_events: number;
    integrity_baselines: number;
  };
  recent_scans: {
    id: string;
    tool_name: string;
    status: string;
    authorization_confirmed: boolean;
    created_at: string;
  }[];
  recent_events: {
    id: string;
    source_tool: string;
    event_type: string;
    severity: string;
    message: string;
    source_ip: string | null;
    occurred_at: string;
  }[];
  active_incidents: {
    id: string;
    incident_key: string;
    title: string;
    severity: string;
    status: string;
    created_at: string;
  }[];
}

interface AnalyticsResponse {
  severity_breakdown: SeverityBucket[];
  scan_volume_by_tool: { tool_name: string; count: number }[];
}

interface ToolStatusResponse {
  database_status: string;
  rust_engine_status: string;
  tools: ToolStatusItem[];
}

function toSeverity(value: string): SeverityLevel {
  const lowered = value.toLowerCase();
  if (lowered === 'critical' || lowered === 'high' || lowered === 'medium' || lowered === 'low') {
    return lowered;
  }
  return 'info';
}

export function DashboardPage() {
  const overviewQuery = useQuery({
    queryKey: ['dashboard-overview'],
    queryFn: () => apiRequest<OverviewResponse>('/dashboard/overview'),
  });

  const analyticsQuery = useQuery({
    queryKey: ['dashboard-analytics'],
    queryFn: () => apiRequest<AnalyticsResponse>('/dashboard/analytics'),
  });

  const toolStatusQuery = useQuery({
    queryKey: ['dashboard-tool-status'],
    queryFn: () => apiRequest<ToolStatusResponse>('/dashboard/tool-status'),
  });

  const data = overviewQuery.data;
  const metrics = data?.metrics;

  const scanColumns: ColumnDef<OverviewResponse['recent_scans'][number]>[] = [
    { key: 'tool', header: 'Module', monospace: true, render: (s) => s.tool_name },
    {
      key: 'status',
      header: 'Status',
      render: (s) => (
        <Badge tone={s.status === 'completed' ? 'success' : s.status === 'failed' ? 'critical' : 'warning'}>
          {s.status}
        </Badge>
      ),
    },
    {
      key: 'created',
      header: 'Timestamp',
      monospace: true,
      align: 'right',
      render: (s) => new Date(s.created_at).toLocaleString(),
    },
  ];

  const eventColumns: ColumnDef<OverviewResponse['recent_events'][number]>[] = [
    { key: 'sev', header: 'Severity', render: (e) => <SeverityBadge severity={toSeverity(e.severity)} /> },
    { key: 'source', header: 'Source', monospace: true, render: (e) => e.source_tool },
    {
      key: 'message',
      header: 'Event',
      render: (e) => <span className="truncate block max-w-[360px]">{e.message}</span>,
    },
    { key: 'ip', header: 'IP', monospace: true, render: (e) => e.source_ip ?? '—' },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">OPERATIONS OVERVIEW</div>
        <h1 className="text-xl font-semibold text-primary">Security Dashboard</h1>
        <p className="text-sm text-secondary mt-1">
          Live telemetry queried directly from the CYBER//LAB database. No fabricated metrics.
        </p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatMetric
          label="Total Operations"
          value={overviewQuery.isLoading ? '—' : metrics?.total_scans ?? 0}
          subtext="Recorded scan & analysis runs"
          icon={<Radar className="h-4 w-4" aria-hidden="true" />}
        />
        <StatMetric
          label="Open Threats"
          value={overviewQuery.isLoading ? '—' : metrics?.open_threats ?? 0}
          subtext="Unresolved SIEM detections"
          tone={metrics && metrics.open_threats > 0 ? 'critical' : 'default'}
          icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
        />
        <StatMetric
          label="Vulnerabilities"
          value={overviewQuery.isLoading ? '—' : metrics?.vulnerability_findings ?? 0}
          subtext="Open & confirmed findings"
          tone={metrics && metrics.vulnerability_findings > 0 ? 'warning' : 'default'}
          icon={<Activity className="h-4 w-4" aria-hidden="true" />}
        />
        <StatMetric
          label="Active Incidents"
          value={overviewQuery.isLoading ? '—' : metrics?.active_incidents ?? 0}
          subtext="Open investigations"
          tone={metrics && metrics.active_incidents > 0 ? 'accent' : 'default'}
          icon={<Siren className="h-4 w-4" aria-hidden="true" />}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Panel
          title="Findings by Severity"
          subtitle="Aggregated across threats, vulnerabilities, and events"
          className="lg:col-span-2"
        >
          <SeverityChart data={analyticsQuery.data?.severity_breakdown ?? []} />
        </Panel>

        <Panel
          title="Active Incidents"
          subtitle="Open investigations"
          actions={
            <Link to="/tools/incidents" className="text-xs text-accent hover:underline">
              View all
            </Link>
          }
          noPadding
        >
          {!overviewQuery.isLoading && (data?.active_incidents.length ?? 0) === 0 ? (
            <EmptyState
              title="No active incidents"
              description="Escalated alerts and manual investigations appear here."
            />
          ) : (
            <ul className="divide-y divide-edge">
              {(data?.active_incidents ?? []).map((inc) => (
                <li key={inc.id} className="px-4 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-accent">{inc.incident_key}</span>
                      <Badge tone="neutral">{inc.status}</Badge>
                    </div>
                    <p className="text-xs text-primary truncate mt-0.5">{inc.title}</p>
                  </div>
                  <SeverityBadge severity={toSeverity(inc.severity)} />
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel
        title="Module Availability"
        subtitle={
          toolStatusQuery.data
            ? `Database: ${toolStatusQuery.data.database_status} · Rust Engine: ${toolStatusQuery.data.rust_engine_status}`
            : 'Checking runtime availability...'
        }
      >
        <ToolStatusGrid tools={toolStatusQuery.data?.tools ?? []} />
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title="Recent Operations"
          subtitle="Latest recorded scans and analysis executions"
          noPadding
        >
          <DataTable
            columns={scanColumns}
            rows={data?.recent_scans ?? []}
            rowKey={(s) => s.id}
            loading={overviewQuery.isLoading}
            emptyTitle="No operations recorded yet"
            emptyDescription="Run an authorised network scan, phishing check, or log analysis to populate history."
          />
        </Panel>

        <Panel
          title="Latest Security Events"
          subtitle="Normalized telemetry ingested into Mini SIEM"
          noPadding
        >
          <DataTable
            columns={eventColumns}
            rows={data?.recent_events ?? []}
            rowKey={(e) => e.id}
            loading={overviewQuery.isLoading}
            emptyTitle="No security events yet"
            emptyDescription="Events emitted by integrated security tools appear here."
          />
        </Panel>
      </div>
    </div>
  );
}
