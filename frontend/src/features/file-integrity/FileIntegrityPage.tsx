import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileCheck2, RefreshCw, Trash2 } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  Input,
  Panel,
  StatMetric,
  Tabs,
  type ColumnDef,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { toast } from '@/stores/toastStore';

interface BaselineSummary {
  baseline_name: string;
  file_count: number;
  last_checked_at: string | null;
}

interface ChangeRecord {
  file_path: string;
  change_status: 'added' | 'modified' | 'deleted';
  sha256_hash: string;
  previous_hash: string | null;
  file_size_bytes: number;
  checked_at?: string;
}

interface VerifyResponse {
  baseline_name: string;
  engine_used: string;
  unchanged_count: number;
  modified_count: number;
  added_count: number;
  deleted_count: number;
  drift_count: number;
  changes: ChangeRecord[];
}

function statusTone(status: string) {
  if (status === 'modified') return 'warning';
  if (status === 'deleted') return 'critical';
  return 'accent';
}

export function FileIntegrityPage() {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'baselines' | 'history'>('baselines');
  const [baselineName, setBaselineName] = useState('');
  const [directoryPath, setDirectoryPath] = useState('');
  const [selectedBaseline, setSelectedBaseline] = useState<string | null>(null);
  const [verifyPath, setVerifyPath] = useState('');
  const [verifyResult, setVerifyResult] = useState<VerifyResponse | null>(null);

  const baselinesQuery = useQuery({
    queryKey: ['fim-baselines'],
    queryFn: () => apiRequest<BaselineSummary[]>('/tools/file-integrity/baselines'),
  });

  const historyQuery = useQuery({
    queryKey: ['fim-history', selectedBaseline],
    queryFn: () =>
      apiRequest<ChangeRecord[]>(`/tools/file-integrity/baselines/${selectedBaseline}/history`),
    enabled: tab === 'history' && Boolean(selectedBaseline),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ baseline_name: string; file_count: number; engine_used: string }>(
        '/tools/file-integrity/baselines',
        {
          method: 'POST',
          body: {
            baseline_name: baselineName.trim(),
            directory_path: directoryPath.trim(),
          },
        },
      ),
    onSuccess: (data) => {
      toast.success('Baseline generated', `${data.file_count} files hashed via ${data.engine_used}`);
      setSelectedBaseline(data.baseline_name);
      setVerifyPath(directoryPath.trim());
      void queryClient.invalidateQueries({ queryKey: ['fim-baselines'] });
    },
    onError: (err) => {
      toast.critical('Baseline creation failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const verifyMutation = useMutation({
    mutationFn: ({ name, path }: { name: string; path: string }) =>
      apiRequest<VerifyResponse>(`/tools/file-integrity/baselines/${name}/verify`, {
        method: 'POST',
        body: { directory_path: path.trim() },
      }),
    onSuccess: (data) => {
      setVerifyResult(data);
      if (data.drift_count === 0) {
        toast.success('Integrity verified', `Zero drift detected on ${data.baseline_name}`);
      } else {
        toast.warning('Integrity drift detected', `${data.drift_count} change(s) logged and alerted`);
      }
      void queryClient.invalidateQueries({ queryKey: ['fim-history'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Verification failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (name: string) =>
      apiRequest(`/tools/file-integrity/baselines/${name}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast.success('Baseline deleted');
      setSelectedBaseline(null);
      setVerifyResult(null);
      void queryClient.invalidateQueries({ queryKey: ['fim-baselines'] });
    },
  });

  const changeColumns: ColumnDef<ChangeRecord>[] = [
    { key: 'status', header: 'Change', render: (c) => <Badge tone={statusTone(c.change_status)}>{c.change_status}</Badge> },
    { key: 'path', header: 'File Path', monospace: true, render: (c) => c.file_path },
    {
      key: 'hash',
      header: 'Current SHA-256',
      render: (c) => (
        <div className="flex items-center gap-2">
          <code className="font-mono text-[11px] text-secondary">{c.sha256_hash.slice(0, 16)}…</code>
          <CopyButton value={c.sha256_hash} label="Copy" />
        </div>
      ),
    },
    { key: 'size', header: 'Bytes', monospace: true, align: 'right', render: (c) => c.file_size_bytes },
  ];

  const baselineColumns: ColumnDef<BaselineSummary>[] = [
    { key: 'name', header: 'Baseline', monospace: true, render: (b) => b.baseline_name },
    { key: 'files', header: 'Files', monospace: true, align: 'right', render: (b) => b.file_count },
    {
      key: 'checked',
      header: 'Last Check',
      monospace: true,
      render: (b) => (b.last_checked_at ? new Date(b.last_checked_at).toLocaleString() : '—'),
    },
    {
      key: 'actions',
      header: '',
      align: 'right',
      render: (b) => (
        <div className="flex items-center justify-end gap-2">
          <Button
            size="sm"
            onClick={(e) => {
              e.stopPropagation();
              setSelectedBaseline(b.baseline_name);
            }}
          >
            Select
          </Button>
          <Button
            size="sm"
            variant="danger"
            onClick={(e) => {
              e.stopPropagation();
              deleteMutation.mutate(b.baseline_name);
            }}
          >
            <Trash2 className="h-3 w-3" aria-hidden="true" />
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 05 · RECON &amp; ASSETS</div>
        <h1 className="text-xl font-semibold text-primary">File Integrity Monitor</h1>
        <p className="text-sm text-secondary mt-1">
          Streaming SHA-256 baseline management and drift detection via persistent Rust or Python worker.
        </p>
      </div>

      <Panel title="Create SHA-256 Baseline" subtitle="Symlinks are skipped and path traversal segments are rejected.">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <Input
            label="Baseline Name"
            monospace
            value={baselineName}
            onChange={(e) => setBaselineName(e.target.value)}
            placeholder="etc-configs"
          />
          <Input
            label="Authorised Directory Path"
            monospace
            value={directoryPath}
            onChange={(e) => setDirectoryPath(e.target.value)}
            placeholder="/srv/app/config"
          />
          <Button
            variant="primary"
            disabled={!baselineName.trim() || !directoryPath.trim()}
            loading={createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
            Generate Baseline
          </Button>
        </div>
      </Panel>

      <Tabs
        value={tab}
        onChange={setTab}
        options={[
          { value: 'baselines', label: 'Baselines & Verify' },
          { value: 'history', label: 'Change History' },
        ]}
      />

      {tab === 'baselines' && (
        <div className="space-y-4">
          <Panel title="Stored Baselines" noPadding>
            <DataTable
              columns={baselineColumns}
              rows={baselinesQuery.data ?? []}
              rowKey={(b) => b.baseline_name}
              loading={baselinesQuery.isLoading}
              onRowClick={(b) => setSelectedBaseline(b.baseline_name)}
              emptyTitle="No baselines recorded"
              emptyDescription="Generate a SHA-256 baseline above to start monitoring file integrity."
            />
          </Panel>

          {selectedBaseline && (
            <Panel title={`Verify Baseline — ${selectedBaseline}`}>
              <div className="flex flex-col sm:flex-row gap-3 items-end">
                <div className="flex-1 w-full">
                  <Input
                    label="Directory Path to Verify"
                    monospace
                    value={verifyPath}
                    onChange={(e) => setVerifyPath(e.target.value)}
                    placeholder="Enter directory matching this baseline"
                  />
                </div>
                <Button
                  variant="primary"
                  disabled={!verifyPath.trim()}
                  loading={verifyMutation.isPending}
                  onClick={() => verifyMutation.mutate({ name: selectedBaseline, path: verifyPath })}
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  Verify Integrity
                </Button>
              </div>
            </Panel>
          )}

          {verifyResult && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <StatMetric label="Unchanged" value={verifyResult.unchanged_count} tone="success" />
                <StatMetric label="Modified" value={verifyResult.modified_count} tone={verifyResult.modified_count > 0 ? 'warning' : 'default'} />
                <StatMetric label="Added" value={verifyResult.added_count} tone={verifyResult.added_count > 0 ? 'accent' : 'default'} />
                <StatMetric label="Deleted" value={verifyResult.deleted_count} tone={verifyResult.deleted_count > 0 ? 'critical' : 'default'} />
              </div>

              <Panel
                title={`Drift Details — ${verifyResult.baseline_name}`}
                subtitle={`Engine: ${verifyResult.engine_used}`}
                noPadding
              >
                <DataTable
                  columns={changeColumns}
                  rows={verifyResult.changes}
                  rowKey={(c) => `${c.change_status}:${c.file_path}`}
                  emptyTitle="Integrity intact"
                  emptyDescription="All files match the recorded SHA-256 baseline digests."
                />
              </Panel>
            </>
          )}
        </div>
      )}

      {tab === 'history' && (
        <Panel title={selectedBaseline ? `Change History — ${selectedBaseline}` : 'Change History'} noPadding>
          <DataTable
            columns={changeColumns}
            rows={historyQuery.data ?? []}
            rowKey={(c) => `${c.file_path}-${c.checked_at ?? c.sha256_hash}`}
            loading={historyQuery.isLoading}
            emptyTitle="No drift history recorded"
            emptyDescription={
              selectedBaseline
                ? 'Run a verification pass to record any integrity changes.'
                : 'Select a baseline from the Baselines tab first.'
            }
          />
        </Panel>
      )}
    </div>
  );
}
