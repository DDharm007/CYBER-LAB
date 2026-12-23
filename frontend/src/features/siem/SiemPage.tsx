import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Send } from 'lucide-react';
import { useState } from 'react';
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
import { toast } from '@/stores/toastStore';

interface SiemEvent {
  id: string;
  source_tool: string;
  event_type: string;
  severity: string;
  message: string;
  source_ip: string | null;
  occurred_at: string;
}

interface SiemAlert {
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  status: string;
  source_tool: string;
  source_ip: string | null;
  description: string;
  created_at: string;
}

interface SiemRule {
  rule_id: string;
  name: string;
  severity: string;
  window: string;
  description: string;
}

interface SiemMetrics {
  total_events: number;
  open_alerts: number;
  critical_alerts: number;
  timeline: { bucket: string; count: number }[];
}

type SiemTab = 'alerts' | 'events' | 'rules' | 'ingest';

function toSeverity(sev: string): SeverityLevel {
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low') return sev;
  return 'info';
}

export function SiemPage() {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<SiemTab>('alerts');
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');

  const [sourceTool, setSourceTool] = useState('custom-sensor');
  const [eventType, setEventType] = useState('auth.failed');
  const [severity, setSeverity] = useState('medium');
  const [sourceIp, setSourceIp] = useState('');
  const [message, setMessage] = useState('');

  const metricsQuery = useQuery({
    queryKey: ['siem-metrics'],
    queryFn: () => apiRequest<SiemMetrics>('/tools/siem/metrics'),
  });

  const alertsQuery = useQuery({
    queryKey: ['siem-alerts', severityFilter],
    queryFn: () =>
      apiRequest<SiemAlert[]>(
        `/tools/siem/alerts${severityFilter ? `?severity=${severityFilter}` : ''}`,
      ),
  });

  const eventsQuery = useQuery({
    queryKey: ['siem-events', severityFilter, search],
    queryFn: () => {
      const params = new URLSearchParams();
      if (severityFilter) params.set('severity', severityFilter);
      if (search.trim()) params.set('search', search.trim());
      const qs = params.toString();
      return apiRequest<SiemEvent[]>(`/tools/siem/events${qs ? `?${qs}` : ''}`);
    },
    enabled: tab === 'events',
  });

  const rulesQuery = useQuery({
    queryKey: ['siem-rules'],
    queryFn: () => apiRequest<SiemRule[]>('/tools/siem/rules'),
  });

  const updateAlertMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiRequest(`/tools/siem/alerts/${id}`, { method: 'PATCH', body: { status } }),
    onSuccess: () => {
      toast.success('Alert updated');
      void queryClient.invalidateQueries({ queryKey: ['siem-alerts'] });
      void queryClient.invalidateQueries({ queryKey: ['siem-metrics'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Alert update failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const escalateMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest<{ incident_id: string; incident_key: string }>(
        `/tools/siem/alerts/${id}/escalate`,
        { method: 'POST' },
      ),
    onSuccess: (res) => {
      toast.success('Escalated to Incident', `Created ${res.incident_key}`);
      void queryClient.invalidateQueries({ queryKey: ['siem-alerts'] });
      void queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Escalation failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const ingestMutation = useMutation({
    mutationFn: () =>
      apiRequest('/tools/siem/events', {
        method: 'POST',
        body: {
          source_tool: sourceTool.trim(),
          event_type: eventType.trim(),
          severity,
          source_ip: sourceIp.trim() || null,
          message: message.trim(),
        },
      }),
    onSuccess: () => {
      toast.success('Event ingested', 'Correlation rules evaluated');
      setMessage('');
      void queryClient.invalidateQueries({ queryKey: ['siem-events'] });
      void queryClient.invalidateQueries({ queryKey: ['siem-alerts'] });
      void queryClient.invalidateQueries({ queryKey: ['siem-metrics'] });
    },
    onError: (err) => {
      toast.critical('Ingestion failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const alertColumns: ColumnDef<SiemAlert>[] = [
    { key: 'sev', header: 'Severity', render: (a) => <SeverityBadge severity={toSeverity(a.severity)} /> },
    { key: 'rule', header: 'Rule', monospace: true, render: (a) => a.rule_id },
    {
      key: 'title',
      header: 'Alert',
      render: (a) => (
        <div>
          <div className="font-medium text-primary">{a.title}</div>
          <div className="text-secondary text-[11px]">{a.description}</div>
        </div>
      ),
    },
    { key: 'ip', header: 'IP', monospace: true, render: (a) => a.source_ip ?? '—' },
    {
      key: 'status',
      header: 'Status',
      render: (a) => (
        <div className="flex items-center gap-2">
          <Select
            aria-label={`Status for ${a.title}`}
            value={a.status}
            onChange={(e) => updateAlertMutation.mutate({ id: a.id, status: e.target.value })}
            options={[
              { value: 'open', label: 'open' },
              { value: 'acknowledged', label: 'acknowledged' },
              { value: 'investigating', label: 'investigating' },
              { value: 'false_positive', label: 'false_positive' },
              { value: 'resolved', label: 'resolved' },
            ]}
            className="h-7 text-xs w-36"
          />
          <Button
            size="sm"
            variant="danger"
            onClick={() => escalateMutation.mutate(a.id)}
            loading={escalateMutation.isPending}
          >
            Escalate
          </Button>
        </div>
      ),
    },
  ];

  const eventColumns: ColumnDef<SiemEvent>[] = [
    { key: 'ts', header: 'Time', monospace: true, render: (e) => new Date(e.occurred_at).toLocaleString() },
    { key: 'sev', header: 'Severity', render: (e) => <SeverityBadge severity={toSeverity(e.severity)} /> },
    { key: 'src', header: 'Source', monospace: true, render: (e) => e.source_tool },
    { key: 'type', header: 'Event Type', monospace: true, render: (e) => e.event_type },
    { key: 'ip', header: 'IP', monospace: true, render: (e) => e.source_ip ?? '—' },
    { key: 'msg', header: 'Message', render: (e) => <span className="truncate block max-w-[320px]">{e.message}</span> },
  ];

  const ruleColumns: ColumnDef<SiemRule>[] = [
    { key: 'id', header: 'Rule ID', monospace: true, render: (r) => r.rule_id },
    { key: 'name', header: 'Name', monospace: true, render: (r) => r.name },
    { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={toSeverity(r.severity)} /> },
    { key: 'win', header: 'Window', render: (r) => <Badge tone="neutral">{r.window}</Badge> },
    { key: 'desc', header: 'Description', render: (r) => r.description },
  ];

  const metrics = metricsQuery.data;

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 06 · OPERATIONS</div>
        <h1 className="text-xl font-semibold text-primary">Mini SIEM</h1>
        <p className="text-sm text-secondary mt-1">
          Centralised event ingestion, deterministic cross-tool correlation rules, and alert triage.
        </p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatMetric label="Total Events" value={metrics?.total_events ?? 0} />
        <StatMetric label="Open Alerts" value={metrics?.open_alerts ?? 0} tone={(metrics?.open_alerts ?? 0) > 0 ? 'warning' : 'default'} />
        <StatMetric label="Critical Alerts" value={metrics?.critical_alerts ?? 0} tone={(metrics?.critical_alerts ?? 0) > 0 ? 'critical' : 'default'} />
        <StatMetric label="Active Rules" value={rulesQuery.data?.length ?? 5} tone="accent" />
      </div>

      {(metrics?.timeline.length ?? 0) > 0 && (
        <Panel title="Ingested Event Timeline" subtitle="UTC hourly event count">
          <div className="h-[180px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={metrics?.timeline ?? []}>
                <XAxis dataKey="bucket" tick={{ fill: '#9297A5', fontSize: 10, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#272A35' }} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#9297A5', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#272A35' }} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#101219', borderColor: '#272A35', fontSize: '12px', color: '#F1F2F6' }} />
                <Bar dataKey="count" fill="#8B7CFF" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      )}

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <Tabs
          value={tab}
          onChange={setTab}
          options={[
            { value: 'alerts', label: 'Alerts', count: alertsQuery.data?.length },
            { value: 'events', label: 'Events' },
            { value: 'rules', label: 'Rules', count: rulesQuery.data?.length },
            { value: 'ingest', label: 'Ingest Event' },
          ]}
        />
        {(tab === 'alerts' || tab === 'events') && (
          <div className="flex items-center gap-2">
            {tab === 'events' && (
              <Input
                aria-label="Search events"
                placeholder="Search events..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="h-7 text-xs w-44"
              />
            )}
            <Select
              aria-label="Filter severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              options={[
                { value: '', label: 'All severities' },
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
                { value: 'info', label: 'Info' },
              ]}
              className="h-7 text-xs w-32"
            />
          </div>
        )}
      </div>

      {tab === 'alerts' && (
        <Panel title="Correlated Detection Alerts" noPadding>
          <DataTable
            columns={alertColumns}
            rows={alertsQuery.data ?? []}
            rowKey={(a) => a.id}
            loading={alertsQuery.isLoading}
            emptyTitle="No correlated alerts"
            emptyDescription="Alerts fire automatically when ingested events match correlation rules."
          />
        </Panel>
      )}

      {tab === 'events' && (
        <Panel title="Normalised Security Events" noPadding>
          <DataTable
            columns={eventColumns}
            rows={eventsQuery.data ?? []}
            rowKey={(e) => e.id}
            loading={eventsQuery.isLoading}
            emptyTitle="No security events recorded"
            emptyDescription="Events emitted by integrated tools or ingested manually appear here."
          />
        </Panel>
      )}

      {tab === 'rules' && (
        <Panel title="Active Correlation Rules" noPadding>
          <DataTable
            columns={ruleColumns}
            rows={rulesQuery.data ?? []}
            rowKey={(r) => r.rule_id}
            loading={rulesQuery.isLoading}
          />
        </Panel>
      )}

      {tab === 'ingest' && (
        <Panel title="Ingest Normalised Event">
          <div className="space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <Input label="Source Tool" monospace value={sourceTool} onChange={(e) => setSourceTool(e.target.value)} />
              <Input label="Event Type" monospace value={eventType} onChange={(e) => setEventType(e.target.value)} />
              <Select
                label="Severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                options={[
                  { value: 'info', label: 'info' },
                  { value: 'low', label: 'low' },
                  { value: 'medium', label: 'medium' },
                  { value: 'high', label: 'high' },
                  { value: 'critical', label: 'critical' },
                ]}
              />
              <Input label="Source IP (optional)" monospace value={sourceIp} onChange={(e) => setSourceIp(e.target.value)} placeholder="10.0.0.5" />
            </div>
            <Textarea label="Event Message" value={message} onChange={(e) => setMessage(e.target.value)} placeholder="Describe the observed security event..." />
            <div className="flex justify-end">
              <Button variant="primary" disabled={!message.trim()} loading={ingestMutation.isPending} onClick={() => ingestMutation.mutate()}>
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                Ingest &amp; Correlate
              </Button>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
