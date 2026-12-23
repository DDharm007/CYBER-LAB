import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldAlert } from 'lucide-react';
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
  SeverityBadge,
  Tabs,
  Textarea,
  type ColumnDef,
  type SeverityLevel,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { toast } from '@/stores/toastStore';

interface ThreatIndicator {
  code: string;
  severity: string;
  weight: number;
  title: string;
  explanation: string;
}

interface RedirectHop {
  url: string;
  status_code: number | null;
  blocked: boolean;
  reason: string | null;
}

interface UrlAnalysisResult {
  id: string;
  normalized_url: string;
  hostname: string;
  risk_score: number;
  risk_level: string;
  ssrf_safe: boolean;
  ssrf_reason: string;
  indicators: ThreatIndicator[];
  redirects: RedirectHop[];
}

interface EmailAnalysisResult {
  id: string;
  subject: string;
  from_domain: string | null;
  reply_to_domain: string | null;
  risk_score: number;
  risk_level: string;
  indicators: ThreatIndicator[];
  extracted_urls: UrlAnalysisResult[];
}

interface HistoryRow {
  id: string;
  kind: string;
  target: string;
  risk_score: number;
  risk_level: string;
  created_at: string;
}

type PhishTab = 'url' | 'email' | 'history';

function toSeverity(level: string): SeverityLevel {
  if (level === 'critical' || level === 'high' || level === 'medium' || level === 'low') return level;
  return 'info';
}

export function PhishingDetectorPage() {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<PhishTab>('url');

  const [urlInput, setUrlInput] = useState('');
  const [inspectRedirects, setInspectRedirects] = useState(false);
  const [urlResult, setUrlResult] = useState<UrlAnalysisResult | null>(null);

  const [rawHeaders, setRawHeaders] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [attachments, setAttachments] = useState('');
  const [emailResult, setEmailResult] = useState<EmailAnalysisResult | null>(null);

  const historyQuery = useQuery({
    queryKey: ['phishing-history'],
    queryFn: () => apiRequest<HistoryRow[]>('/tools/phishing-detector/history'),
    enabled: tab === 'history',
  });

  const urlMutation = useMutation({
    mutationFn: () =>
      apiRequest<UrlAnalysisResult>('/tools/phishing-detector/analyze-url', {
        method: 'POST',
        body: { url: urlInput.trim(), inspect_redirects: inspectRedirects },
      }),
    onSuccess: (data) => {
      setUrlResult(data);
      void queryClient.invalidateQueries({ queryKey: ['phishing-history'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('URL inspection failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const emailMutation = useMutation({
    mutationFn: () =>
      apiRequest<EmailAnalysisResult>('/tools/phishing-detector/analyze-email', {
        method: 'POST',
        body: {
          raw_headers: rawHeaders,
          subject,
          body,
          attachments: attachments
            .split(',')
            .map((a) => a.trim())
            .filter(Boolean),
        },
      }),
    onSuccess: (data) => {
      setEmailResult(data);
      void queryClient.invalidateQueries({ queryKey: ['phishing-history'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
    onError: (err) => {
      toast.critical('Email analysis failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const indicatorColumns: ColumnDef<ThreatIndicator>[] = [
    { key: 'sev', header: 'Severity', render: (i) => <SeverityBadge severity={toSeverity(i.severity)} /> },
    { key: 'code', header: 'Code', monospace: true, render: (i) => i.code },
    {
      key: 'detail',
      header: 'Indicator',
      render: (i) => (
        <div>
          <div className="font-medium text-primary">{i.title}</div>
          <div className="text-secondary mt-0.5">{i.explanation}</div>
        </div>
      ),
    },
    { key: 'weight', header: 'Weight', monospace: true, align: 'right', render: (i) => `+${i.weight}` },
  ];

  const historyColumns: ColumnDef<HistoryRow>[] = [
    { key: 'kind', header: 'Type', render: (h) => <Badge tone="neutral">{h.kind}</Badge> },
    { key: 'target', header: 'Target', monospace: true, render: (h) => <span className="truncate block max-w-[360px]">{h.target}</span> },
    { key: 'score', header: 'Score', monospace: true, align: 'right', render: (h) => `${h.risk_score}/100` },
    { key: 'risk', header: 'Verdict', render: (h) => <SeverityBadge severity={toSeverity(h.risk_level)} /> },
    { key: 'created', header: 'Analyzed', monospace: true, render: (h) => new Date(h.created_at).toLocaleString() },
  ];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 03 · DETECTION &amp; FORENSICS</div>
        <h1 className="text-xl font-semibold text-primary">Phishing Detector</h1>
        <p className="text-sm text-secondary mt-1">
          Inspect suspicious URLs, homographs, email authentication headers, and attachments safely.
          Extracted URLs are never rendered as clickable links.
        </p>
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        options={[
          { value: 'url', label: 'URL Analysis' },
          { value: 'email', label: 'Email Analysis' },
          { value: 'history', label: 'History' },
        ]}
      />

      {tab === 'url' && (
        <div className="space-y-4">
          <Panel title="URL & Domain Inspector" subtitle="SSRF-guarded: private IPs, loopback, and cloud metadata endpoints are blocked.">
            <div className="space-y-3">
              <Input
                label="Suspicious URL"
                monospace
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/verify"
              />
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <Checkbox
                  label="Trace redirect chain safely (SSRF-guarded HEAD requests)"
                  description="Blocks non-public IPs and follows at most 5 redirects."
                  checked={inspectRedirects}
                  onChange={(e) => setInspectRedirects(e.target.checked)}
                />
                <Button
                  variant="primary"
                  disabled={!urlInput.trim()}
                  loading={urlMutation.isPending}
                  onClick={() => urlMutation.mutate()}
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  Inspect URL
                </Button>
              </div>
            </div>
          </Panel>

          {urlResult && (
            <div className="space-y-4">
              <Panel
                title="Risk Assessment"
                actions={<SeverityBadge severity={toSeverity(urlResult.risk_level)} />}
              >
                <ProgressBar
                  value={urlResult.risk_score}
                  tone={urlResult.risk_score >= 45 ? 'critical' : urlResult.risk_score >= 20 ? 'warning' : 'success'}
                  label={`Phishing Risk Score (${urlResult.risk_score}/100)`}
                />
                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                  <code className="bg-canvas border border-edge rounded px-2.5 py-1 font-mono text-primary break-all">
                    {urlResult.normalized_url}
                  </code>
                  <CopyButton value={urlResult.normalized_url} />
                  <Badge tone={urlResult.ssrf_safe ? 'success' : 'warning'}>
                    {urlResult.ssrf_safe ? 'SSRF Safe' : 'SSRF Blocked'}
                  </Badge>
                </div>
              </Panel>

              <Panel title="Threat Indicators" noPadding>
                <DataTable
                  columns={indicatorColumns}
                  rows={urlResult.indicators}
                  rowKey={(i) => i.code}
                  emptyTitle="No phishing indicators flagged"
                  emptyDescription="Static URL heuristics did not find suspicious patterns."
                />
              </Panel>

              {urlResult.redirects.length > 0 && (
                <Panel title="Redirect Trace">
                  <ul className="space-y-2 text-xs">
                    {urlResult.redirects.map((hop, idx) => (
                      <li key={`${hop.url}-${idx}`} className="flex flex-wrap items-center gap-2 border border-edge bg-canvas rounded px-3 py-2">
                        <span className="font-mono text-secondary">#{idx + 1}</span>
                        <Badge tone={hop.blocked ? 'critical' : 'neutral'}>
                          {hop.blocked ? 'BLOCKED' : String(hop.status_code ?? '—')}
                        </Badge>
                        <code className="font-mono text-primary break-all">{hop.url}</code>
                        {hop.reason && <span className="text-critical">{hop.reason}</span>}
                      </li>
                    ))}
                  </ul>
                </Panel>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'email' && (
        <div className="space-y-4">
          <Panel title="Email Header & Content Inspector">
            <div className="space-y-3">
              <Textarea
                label="Raw Email Headers (optional)"
                monospace
                value={rawHeaders}
                onChange={(e) => setRawHeaders(e.target.value)}
                placeholder={'From: Security <alert@trusted.example>\nReply-To: attacker@evil.xyz\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail'}
              />
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <Input
                  label="Subject"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="Urgent account verification"
                />
                <Input
                  label="Attachment Filenames (comma-separated)"
                  monospace
                  value={attachments}
                  onChange={(e) => setAttachments(e.target.value)}
                  placeholder="invoice.pdf.exe, report.docx"
                />
              </div>
              <Textarea
                label="Message Body"
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="Paste raw email text to inspect URLs and social-engineering cues..."
              />
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  disabled={!rawHeaders.trim() && !subject.trim() && !body.trim() && !attachments.trim()}
                  loading={emailMutation.isPending}
                  onClick={() => emailMutation.mutate()}
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  Analyze Email
                </Button>
              </div>
            </div>
          </Panel>

          {emailResult && (
            <div className="space-y-4">
              <Panel
                title="Email Verdict"
                actions={<SeverityBadge severity={toSeverity(emailResult.risk_level)} />}
              >
                <ProgressBar
                  value={emailResult.risk_score}
                  tone={emailResult.risk_score >= 45 ? 'critical' : emailResult.risk_score >= 20 ? 'warning' : 'success'}
                  label={`Composite Email Risk Score (${emailResult.risk_score}/100)`}
                />
              </Panel>

              <Panel title="Detected Indicators" noPadding>
                <DataTable
                  columns={indicatorColumns}
                  rows={emailResult.indicators}
                  rowKey={(i) => i.code}
                  emptyTitle="No email threat indicators"
                  emptyDescription="Headers, attachments, and cues appear benign."
                />
              </Panel>

              {emailResult.extracted_urls.length > 0 && (
                <Panel title="Extracted URLs (Defanged — Non-Clickable)">
                  <div className="space-y-2">
                    {emailResult.extracted_urls.map((u, idx) => (
                      <div key={`${u.normalized_url}-${idx}`} className="flex items-center justify-between gap-2 border border-edge bg-canvas rounded px-3 py-2">
                        <code className="text-xs font-mono text-primary break-all">
                          {u.normalized_url}
                        </code>
                        <div className="flex items-center gap-2 shrink-0">
                          <SeverityBadge severity={toSeverity(u.risk_level)} />
                          <CopyButton value={u.normalized_url} />
                        </div>
                      </div>
                    ))}
                  </div>
                </Panel>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'history' && (
        <Panel title="Analysis History" noPadding>
          <DataTable
            columns={historyColumns}
            rows={historyQuery.data ?? []}
            rowKey={(h) => h.id}
            loading={historyQuery.isLoading}
            emptyTitle="No phishing analyses yet"
            emptyDescription="Inspected URLs and emails are logged here."
          />
        </Panel>
      )}
    </div>
  );
}
