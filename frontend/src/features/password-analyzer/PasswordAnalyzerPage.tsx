import { useMutation } from '@tanstack/react-query';
import { Eye, EyeOff, KeyRound, Lock, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { useState } from 'react';
import {
  Badge,
  Button,
  Checkbox,
  CopyButton,
  Input,
  Panel,
  ProgressBar,
  StatMetric,
} from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { toast } from '@/stores/toastStore';

interface PasswordAnalysis {
  score: number;
  strength: 'very_weak' | 'weak' | 'moderate' | 'strong' | 'very_strong';
  length: number;
  pool_size: number;
  entropy_bits: number;
  shannon_entropy_bits: number;
  character_distribution: {
    lowercase: number;
    uppercase: number;
    digits: number;
    symbols: number;
  };
  crack_time_estimates: {
    fast_gpu_sha256: string;
    hardened_argon2id: string;
  };
  weaknesses: string[];
  suggestions: string[];
  dictionary_match: boolean;
}

const STRENGTH_META: Record<
  PasswordAnalysis['strength'],
  { label: string; tone: 'critical' | 'warning' | 'accent' | 'success'; bar: 'critical' | 'warning' | 'accent' | 'success' }
> = {
  very_weak: { label: 'Very Weak', tone: 'critical', bar: 'critical' },
  weak: { label: 'Weak', tone: 'critical', bar: 'critical' },
  moderate: { label: 'Moderate', tone: 'warning', bar: 'warning' },
  strong: { label: 'Strong', tone: 'success', bar: 'success' },
  very_strong: { label: 'Very Strong', tone: 'success', bar: 'success' },
};

export function PasswordAnalyzerPage() {
  const [password, setPassword] = useState('');
  const [reveal, setReveal] = useState(false);
  const [genLength, setGenLength] = useState('20');
  const [includeSymbols, setIncludeSymbols] = useState(true);
  const [generated, setGenerated] = useState<string | null>(null);
  const [result, setResult] = useState<PasswordAnalysis | null>(null);

  const analyzeMutation = useMutation({
    mutationFn: (value: string) =>
      apiRequest<PasswordAnalysis>('/tools/password-analyzer/analyze', {
        method: 'POST',
        body: { password: value },
      }),
    onSuccess: (data) => setResult(data),
    onError: (err) => {
      toast.critical('Analysis failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ password: string; analysis: PasswordAnalysis }>(
        '/tools/password-analyzer/generate',
        {
          method: 'POST',
          body: { length: Number(genLength) || 20, include_symbols: includeSymbols },
        },
      ),
    onSuccess: (data) => {
      setGenerated(data.password);
      setResult(data.analysis);
      toast.success('Secure password generated');
    },
    onError: (err) => {
      toast.critical('Generation failed', err instanceof ApiError ? err.message : undefined);
    },
  });

  const meta = result ? STRENGTH_META[result.strength] : null;
  const dist = result?.character_distribution;

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-xs text-accent">TOOL 02 · RECON &amp; ASSETS</div>
        <h1 className="text-xl font-semibold text-primary">Password Analyzer</h1>
        <p className="text-sm text-secondary mt-1">
          Entropy, pattern, and local dictionary assessment with zero persistence or external API calls.
        </p>
      </div>

      <div className="border border-success/30 bg-success/10 rounded px-4 py-2.5 flex items-center gap-2.5 text-xs text-success">
        <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span>
          Privacy guarantee: passwords are evaluated strictly in memory, never stored in the database,
          never written to logs, and never transmitted to third-party services.
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Panel title="Evaluate Password" className="lg:col-span-2">
          <div className="space-y-3">
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <Input
                  label="Candidate Password"
                  type={reveal ? 'text' : 'password'}
                  autoComplete="off"
                  monospace
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter a password to evaluate..."
                />
              </div>
              <Button
                aria-label={reveal ? 'Hide password' : 'Show password'}
                onClick={() => setReveal((r) => !r)}
              >
                {reveal ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </Button>
              <Button
                aria-label="Clear password"
                variant="ghost"
                onClick={() => {
                  setPassword('');
                  setResult(null);
                  setGenerated(null);
                }}
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs text-secondary font-mono tabular-nums">
                Length: {password.length} char{password.length === 1 ? '' : 's'}
              </span>
              <Button
                variant="primary"
                disabled={!password}
                loading={analyzeMutation.isPending}
                onClick={() => analyzeMutation.mutate(password)}
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                Analyze Strength
              </Button>
            </div>
          </div>
        </Panel>

        <Panel title="CSPRNG Generator" subtitle="Uses Python secrets module">
          <div className="space-y-3">
            <Input
              label="Length (12–64)"
              type="number"
              min={12}
              max={64}
              value={genLength}
              onChange={(e) => setGenLength(e.target.value)}
            />
            <Checkbox
              label="Include special symbols"
              checked={includeSymbols}
              onChange={(e) => setIncludeSymbols(e.target.checked)}
            />
            <Button
              variant="secondary"
              className="w-full"
              loading={generateMutation.isPending}
              onClick={() => generateMutation.mutate()}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Generate Strong Password
            </Button>
            {generated && (
              <div className="flex items-center gap-2 bg-canvas border border-edge rounded px-2.5 py-2">
                <code className="text-xs font-mono text-primary truncate flex-1">{generated}</code>
                <CopyButton value={generated} />
              </div>
            )}
          </div>
        </Panel>
      </div>

      {result && meta && dist && (
        <>
          <Panel
            title="Strength Assessment"
            actions={<Badge tone={meta.tone}>{meta.label}</Badge>}
          >
            <ProgressBar
              value={result.score}
              max={100}
              tone={meta.bar}
              label={`Composite Security Score (${result.score}/100)`}
            />
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mt-4">
              <StatMetric label="Entropy" value={`${result.entropy_bits} bits`} subtext={`Pool size: ${result.pool_size}`} />
              <StatMetric label="Dictionary" value={result.dictionary_match ? 'Match' : 'Clear'} tone={result.dictionary_match ? 'critical' : 'success'} />
              <StatMetric label="Crack (SHA-256)" value={result.crack_time_estimates.fast_gpu_sha256} subtext="Fast GPU offline" />
              <StatMetric label="Crack (Argon2id)" value={result.crack_time_estimates.hardened_argon2id} subtext="Hardened KDF" />
            </div>
          </Panel>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Panel title="Character Distribution">
              <div className="space-y-3">
                <ProgressBar value={dist.lowercase} max={Math.max(1, result.length)} label={`Lowercase (${dist.lowercase})`} tone="accent" />
                <ProgressBar value={dist.uppercase} max={Math.max(1, result.length)} label={`Uppercase (${dist.uppercase})`} tone="success" />
                <ProgressBar value={dist.digits} max={Math.max(1, result.length)} label={`Digits (${dist.digits})`} tone="warning" />
                <ProgressBar value={dist.symbols} max={Math.max(1, result.length)} label={`Symbols (${dist.symbols})`} tone="critical" />
              </div>
            </Panel>

            <Panel title="Weaknesses & Recommendations">
              <div className="space-y-3 text-xs">
                {result.weaknesses.length > 0 ? (
                  <ul className="space-y-1.5">
                    {result.weaknesses.map((item) => (
                      <li key={item} className="flex items-start gap-2 text-critical">
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-success">No common patterns or dictionary weaknesses detected.</p>
                )}

                {result.suggestions.length > 0 && (
                  <div className="pt-2 border-t border-edge space-y-1">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-secondary">
                      Recommendations
                    </div>
                    <ul className="list-disc pl-4 space-y-1 text-secondary">
                      {result.suggestions.map((tip) => (
                        <li key={tip}>{tip}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
