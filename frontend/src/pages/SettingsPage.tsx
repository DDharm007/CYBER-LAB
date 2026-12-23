import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trash2 } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  DataTable,
  Panel,
  Select,
  Tabs,
  type ColumnDef,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore, type AuthUser, type UserRole } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

interface SessionRow {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  is_active: boolean;
}

interface AuditLogRow {
  id: string;
  action: string;
  status: string;
  user_id: string | null;
  resource_type: string | null;
  ip_address: string | null;
  created_at: string;
}

type SettingsTab = 'profile' | 'sessions' | 'users' | 'audit';

export function SettingsPage() {
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const isAdmin = user?.role === 'admin';
  const [tab, setTab] = useState<SettingsTab>('profile');

  const sessionsQuery = useQuery({
    queryKey: ['auth-sessions'],
    queryFn: () => apiRequest<SessionRow[]>('/auth/sessions'),
    enabled: Boolean(user),
  });

  const usersQuery = useQuery({
    queryKey: ['admin-users'],
    queryFn: () => apiRequest<AuthUser[]>('/admin/users'),
    enabled: isAdmin && tab === 'users',
  });

  const auditQuery = useQuery({
    queryKey: ['admin-audit-logs'],
    queryFn: () => apiRequest<AuditLogRow[]>('/admin/audit-logs?limit=100'),
    enabled: isAdmin && tab === 'audit',
  });

  const revokeMutation = useMutation({
    mutationFn: (sessionId: string) =>
      apiRequest(`/auth/sessions/${sessionId}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast.success('Session revoked');
      void queryClient.invalidateQueries({ queryKey: ['auth-sessions'] });
    },
    onError: (err) => {
      toast.critical('Failed to revoke session', err instanceof ApiError ? err.message : undefined);
    },
  });

  const roleMutation = useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: UserRole }) =>
      apiRequest<AuthUser>(`/admin/users/${userId}/role`, { method: 'PATCH', body: { role } }),
    onSuccess: (updated) => {
      toast.success('Role updated', `${updated.username} is now ${updated.role}`);
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-audit-logs'] });
    },
    onError: (err) => {
      toast.critical('Role update rejected', err instanceof ApiError ? err.message : undefined);
    },
  });

  const tabs: { value: SettingsTab; label: string }[] = [
    { value: 'profile', label: 'Profile' },
    { value: 'sessions', label: 'Sessions' },
    ...(isAdmin
      ? [
          { value: 'users' as const, label: 'Users & Roles' },
          { value: 'audit' as const, label: 'Audit Logs' },
        ]
      : []),
  ];

  const sessionColumns: ColumnDef<SessionRow>[] = [
    { key: 'status', header: 'State', render: (s) => <Badge tone={s.is_active ? 'success' : 'neutral'}>{s.is_active ? 'Active' : 'Revoked'}</Badge> },
    { key: 'ip', header: 'IP Address', monospace: true, render: (s) => s.ip_address ?? '—' },
    { key: 'ua', header: 'User Agent', render: (s) => <span className="text-secondary truncate max-w-[260px] block">{s.user_agent ?? '—'}</span> },
    { key: 'created', header: 'Created', monospace: true, render: (s) => new Date(s.created_at).toLocaleString() },
    {
      key: 'actions',
      header: '',
      align: 'right',
      render: (s) =>
        s.is_active ? (
          <Button
            size="sm"
            variant="danger"
            onClick={() => revokeMutation.mutate(s.id)}
            loading={revokeMutation.isPending}
          >
            <Trash2 className="h-3 w-3" aria-hidden="true" />
            Revoke
          </Button>
        ) : null,
    },
  ];

  const userColumns: ColumnDef<AuthUser>[] = [
    { key: 'username', header: 'Username', monospace: true, render: (u) => u.username },
    { key: 'email', header: 'Email', render: (u) => u.email },
    {
      key: 'role',
      header: 'Role',
      render: (u) => (
        <Select
          aria-label={`Role for ${u.username}`}
          value={u.role}
          onChange={(e) => roleMutation.mutate({ userId: u.id, role: e.target.value as UserRole })}
          options={[
            { value: 'admin', label: 'admin' },
            { value: 'analyst', label: 'analyst' },
            { value: 'viewer', label: 'viewer' },
          ]}
          className="h-7 text-xs w-28"
        />
      ),
    },
    { key: 'created', header: 'Joined', monospace: true, render: (u) => new Date(u.created_at).toLocaleDateString() },
  ];

  const auditColumns: ColumnDef<AuditLogRow>[] = [
    { key: 'time', header: 'Timestamp', monospace: true, render: (a) => new Date(a.created_at).toLocaleString() },
    { key: 'action', header: 'Action', monospace: true, render: (a) => a.action },
    { key: 'status', header: 'Status', render: (a) => <Badge tone={a.status === 'success' ? 'success' : 'critical'}>{a.status}</Badge> },
    { key: 'ip', header: 'Source IP', monospace: true, render: (a) => a.ip_address ?? '—' },
    { key: 'resource', header: 'Resource', monospace: true, render: (a) => a.resource_type ?? '—' },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">PLATFORM CONFIGURATION</div>
        <h1 className="text-xl font-semibold text-primary">Account &amp; Security Settings</h1>
        <p className="text-sm text-secondary mt-1">
          Manage your identity, active sessions, role assignments, and sanitized audit trail.
        </p>
      </div>

      <Tabs value={tab} options={tabs} onChange={setTab} />

      {tab === 'profile' && user && (
        <Panel title="Operator Identity" subtitle="Permissions are enforced server-side via RBAC.">
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <dt className="text-secondary font-mono uppercase text-[11px]">Username</dt>
              <dd className="text-primary font-mono mt-1">{user.username}</dd>
            </div>
            <div>
              <dt className="text-secondary font-mono uppercase text-[11px]">Email</dt>
              <dd className="text-primary mt-1">{user.email}</dd>
            </div>
            <div>
              <dt className="text-secondary font-mono uppercase text-[11px]">Assigned Role</dt>
              <dd className="mt-1">
                <Badge tone="accent">{user.role}</Badge>
              </dd>
            </div>
            <div>
              <dt className="text-secondary font-mono uppercase text-[11px]">Permissions</dt>
              <dd className="flex flex-wrap gap-1 mt-1">
                {user.permissions.map((perm) => (
                  <Badge key={perm} tone="neutral">
                    {perm}
                  </Badge>
                ))}
              </dd>
            </div>
          </dl>
        </Panel>
      )}

      {tab === 'sessions' && (
        <Panel title="Active & Recent Sessions" noPadding>
          <DataTable
            columns={sessionColumns}
            rows={sessionsQuery.data ?? []}
            rowKey={(s) => s.id}
            loading={sessionsQuery.isLoading}
            emptyTitle="No sessions"
            emptyDescription="Sign in to establish an authenticated session."
          />
        </Panel>
      )}

      {tab === 'users' && isAdmin && (
        <Panel title="User Role Administration" noPadding>
          <DataTable
            columns={userColumns}
            rows={usersQuery.data ?? []}
            rowKey={(u) => u.id}
            loading={usersQuery.isLoading}
            emptyTitle="No users found"
            emptyDescription="Registered operators will appear here."
          />
        </Panel>
      )}

      {tab === 'audit' && isAdmin && (
        <Panel title="Sanitized Security Audit Logs" noPadding>
          <DataTable
            columns={auditColumns}
            rows={auditQuery.data ?? []}
            rowKey={(a) => a.id}
            loading={auditQuery.isLoading}
            emptyTitle="No audit entries"
            emptyDescription="Authentication and administration events will appear here."
          />
        </Panel>
      )}
    </div>
  );
}
