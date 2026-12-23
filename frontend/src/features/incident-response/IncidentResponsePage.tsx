import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Plus, Siren } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  Checkbox,
  CopyButton,
  EmptyState,
  Input,
  Modal,
  Panel,
  Select,
  SeverityBadge,
  Textarea,
  type SeverityLevel,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

interface ChecklistItem {
  id: string;
  label: string;
  done: boolean;
}

interface TimelineEntry {
  timestamp: string;
  actor: string;
  action: string;
  detail: string;
}

interface EvidenceItem {
  id: string;
  evidence_type: string;
  title: string;
  content: string;
  sha256_hash: string | null;
  created_at: string;
}

interface IncidentSummary {
  id: string;
  incident_key: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  containment_checklist: ChecklistItem[];
  remediation_checklist: ChecklistItem[];
  timeline: TimelineEntry[];
  created_at: string;
}

interface IncidentDetail extends IncidentSummary {
  evidence: EvidenceItem[];
}

function toSeverity(sev: string): SeverityLevel {
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low') return sev;
  return 'info';
}

export function IncidentResponsePage() {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState('high');
  const [newCategory, setNewCategory] = useState('intrusion');

  const [evTitle, setEvTitle] = useState('');
  const [evType, setEvType] = useState('log_excerpt');
  const [evContent, setEvContent] = useState('');
  const [noteText, setNoteText] = useState('');

  const listQuery = useQuery({
    queryKey: ['incidents-list'],
    queryFn: () => apiRequest<IncidentSummary[]>('/tools/incidents'),
  });

  const detailQuery = useQuery({
    queryKey: ['incident-detail', selectedId],
    queryFn: () => apiRequest<IncidentDetail>(`/tools/incidents/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest<IncidentDetail>('/tools/incidents', {
        method: 'POST',
        body: {
          title: newTitle.trim(),
          description: newDesc.trim(),
          severity: newSeverity,
          category: newCategory.trim() || 'general',
        },
      }),
    onSuccess: (created) => {
      setCreateOpen(false);
      setNewTitle('');
      setNewDesc('');
      setSelectedId(created.id);
      toast.success('Incident opened', created.incident_key);
      void queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Failed to create incident', err instanceof ApiError ? err.message : undefined);
    },
  });

  const updateMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiRequest<IncidentDetail>(`/tools/incidents/${selectedId}`, { method: 'PATCH', body }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] });
      void queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const evidenceMutation = useMutation({
    mutationFn: () =>
      apiRequest<EvidenceItem>(`/tools/incidents/${selectedId}/evidence`, {
        method: 'POST',
        body: { evidence_type: evType, title: evTitle.trim(), content: evContent },
      }),
    onSuccess: () => {
      setEvTitle('');
      setEvContent('');
      toast.success('Evidence hashed and attached');
      void queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] });
    },
  });

  const noteMutation = useMutation({
    mutationFn: () =>
      apiRequest<IncidentDetail>(`/tools/incidents/${selectedId}/notes`, {
        method: 'POST',
        body: { note: noteText.trim() },
      }),
    onSuccess: () => {
      setNoteText('');
      void queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] });
    },
  });

  const handleReport = async (format: 'markdown' | 'json') => {
    if (!selectedId) return;
    const token = useAuthStore.getState().accessToken;
    const res = await fetch(`/api/v1/tools/incidents/${selectedId}/report?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      toast.critical('Report export failed', `HTTP ${res.status}`);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${detailQuery.data?.incident_key ?? selectedId}.${format === 'markdown' ? 'md' : 'json'}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const active = detailQuery.data;

  const toggleChecklist = (
    field: 'containment_checklist' | 'remediation_checklist',
    itemId: string,
  ) => {
    if (!active) return;
    const updated = active[field].map((item) =>
      item.id === itemId ? { ...item, done: !item.done } : item,
    );
    updateMutation.mutate({ [field]: updated });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="font-mono text-xs text-accent">TOOL 10 · OPERATIONS</div>
          <h1 className="text-xl font-semibold text-primary">Incident Response</h1>
          <p className="text-sm text-secondary mt-1">
            Structured incident lifecycle, SHA-256 evidence locker, checklists, timeline, and reporting.
          </p>
        </div>
        <Button variant="primary" onClick={() => setCreateOpen(true)}>
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          New Incident
        </Button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Panel title="Incidents" className="lg:col-span-4" noPadding>
          {(listQuery.data?.length ?? 0) === 0 ? (
            <EmptyState
              icon={<Siren className="h-4 w-4" aria-hidden="true" />}
              title="No incidents opened"
              description="Create an incident or escalate an alert from Mini SIEM."
            />
          ) : (
            <ul className="divide-y divide-edge max-h-[640px] overflow-y-auto">
              {(listQuery.data ?? []).map((inc) => {
                const isSelected = inc.id === selectedId;
                return (
                  <li key={inc.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(inc.id)}
                      className={`w-full text-left px-4 py-3 transition-colors ${
                        isSelected ? 'bg-elevated' : 'hover:bg-elevated/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs text-accent">{inc.incident_key}</span>
                        <SeverityBadge severity={toSeverity(inc.severity)} />
                      </div>
                      <p className="text-xs font-medium text-primary mt-1 truncate">{inc.title}</p>
                      <div className="flex items-center gap-2 mt-1">
                        <Badge tone="neutral">{inc.status}</Badge>
                        <span className="text-[10px] font-mono text-secondary">{inc.category}</span>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>

        <div className="lg:col-span-8 space-y-4">
          {!active ? (
            <Panel>
              <EmptyState
                title="Select an incident"
                description="Choose an incident from the queue to manage checklists, evidence, and timeline."
              />
            </Panel>
          ) : (
            <>
              <Panel
                title={`${active.incident_key} — ${active.title}`}
                subtitle={active.description || 'No description'}
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      aria-label="Incident status"
                      value={active.status}
                      onChange={(e) => updateMutation.mutate({ status: e.target.value })}
                      options={[
                        { value: 'open', label: 'open' },
                        { value: 'investigating', label: 'investigating' },
                        { value: 'contained', label: 'contained' },
                        { value: 'remediated', label: 'remediated' },
                        { value: 'closed', label: 'closed' },
                      ]}
                      className="h-7 text-xs w-32"
                    />
                    <Button size="sm" onClick={() => handleReport('markdown')}>
                      <Download className="h-3 w-3" aria-hidden="true" />
                      MD
                    </Button>
                    <Button size="sm" onClick={() => handleReport('json')}>
                      <Download className="h-3 w-3" aria-hidden="true" />
                      JSON
                    </Button>
                  </div>
                }
              >
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <h3 className="text-xs font-mono uppercase tracking-wider text-secondary">
                      Containment Checklist
                    </h3>
                    {active.containment_checklist.map((item) => (
                      <Checkbox
                        key={item.id}
                        label={item.label}
                        checked={item.done}
                        onChange={() => toggleChecklist('containment_checklist', item.id)}
                      />
                    ))}
                  </div>
                  <div className="space-y-2">
                    <h3 className="text-xs font-mono uppercase tracking-wider text-secondary">
                      Remediation Checklist
                    </h3>
                    {active.remediation_checklist.map((item) => (
                      <Checkbox
                        key={item.id}
                        label={item.label}
                        checked={item.done}
                        onChange={() => toggleChecklist('remediation_checklist', item.id)}
                      />
                    ))}
                  </div>
                </div>
              </Panel>

              <Panel title="Evidence Locker (SHA-256 Verified)">
                <div className="space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                    <Input label="Evidence Title" value={evTitle} onChange={(e) => setEvTitle(e.target.value)} placeholder="auth.log snippet" />
                    <Select
                      label="Type"
                      value={evType}
                      onChange={(e) => setEvType(e.target.value)}
                      options={[
                        { value: 'log_excerpt', label: 'log_excerpt' },
                        { value: 'ioc', label: 'ioc' },
                        { value: 'siem_alert', label: 'siem_alert' },
                        { value: 'artifact', label: 'artifact' },
                      ]}
                    />
                    <div className="flex items-end">
                      <Button
                        variant="secondary"
                        className="w-full"
                        disabled={!evTitle.trim() || !evContent.trim()}
                        loading={evidenceMutation.isPending}
                        onClick={() => evidenceMutation.mutate()}
                      >
                        Attach Evidence
                      </Button>
                    </div>
                  </div>
                  <Textarea
                    label="Evidence Content"
                    monospace
                    value={evContent}
                    onChange={(e) => setEvContent(e.target.value)}
                    placeholder="Paste forensic log excerpt, IOC list, or finding JSON..."
                  />
                  {active.evidence.length > 0 && (
                    <ul className="divide-y divide-edge border border-edge rounded bg-canvas">
                      {active.evidence.map((ev) => (
                        <li key={ev.id} className="px-3 py-2.5 space-y-1 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-primary">{ev.title}</span>
                            <Badge tone="neutral">{ev.evidence_type}</Badge>
                          </div>
                          {ev.sha256_hash && (
                            <div className="flex items-center gap-2">
                              <code className="font-mono text-[10px] text-secondary truncate">
                                sha256:{ev.sha256_hash}
                              </code>
                              <CopyButton value={ev.sha256_hash} label="Hash" />
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </Panel>

              <Panel title="Investigation Timeline">
                <div className="space-y-3">
                  <div className="flex gap-2">
                    <Input
                      aria-label="Investigation note"
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Add investigation note..."
                      className="flex-1"
                    />
                    <Button
                      variant="primary"
                      disabled={!noteText.trim()}
                      loading={noteMutation.isPending}
                      onClick={() => noteMutation.mutate()}
                    >
                      Log Note
                    </Button>
                  </div>
                  <ul className="space-y-2 text-xs">
                    {active.timeline.map((t, idx) => (
                      <li key={`${t.timestamp}-${idx}`} className="border-l-2 border-accent/60 pl-3 py-1">
                        <div className="font-mono text-[10px] text-secondary">
                          {new Date(t.timestamp).toLocaleString()} · {t.actor} · {t.action}
                        </div>
                        <p className="text-primary mt-0.5">{t.detail}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              </Panel>
            </>
          )}
        </div>
      </div>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Open Security Incident"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newTitle.trim()}
              loading={createMutation.isPending}
              onClick={() => createMutation.mutate()}
            >
              Create Incident
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Input label="Title" value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="Compromised SSH credentials" />
          <div className="grid grid-cols-2 gap-3">
            <Select
              label="Severity"
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
              options={[
                { value: 'critical', label: 'critical' },
                { value: 'high', label: 'high' },
                { value: 'medium', label: 'medium' },
                { value: 'low', label: 'low' },
              ]}
            />
            <Input label="Category" monospace value={newCategory} onChange={(e) => setNewCategory(e.target.value)} />
          </div>
          <Textarea label="Description" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
        </div>
      </Modal>
    </div>
  );
}
