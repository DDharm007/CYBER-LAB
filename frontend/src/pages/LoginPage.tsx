import { Shield } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { z } from 'zod';
import { Button, Input } from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore, type AuthTokens, type AuthUser } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

const loginSchema = z.object({
  email: z.string().email('Enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
});

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const setSession = useAuthStore((s) => s.setSession);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState<{ email?: string; password?: string }>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const redirectTo =
    (location.state as { from?: string } | null)?.from ?? '/';

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const parsed = loginSchema.safeParse({ email, password });
    if (!parsed.success) {
      const errs = parsed.error.flatten().fieldErrors;
      setFieldErrors({ email: errs.email?.[0], password: errs.password?.[0] });
      return;
    }
    setFieldErrors({});
    setSubmitting(true);
    try {
      const data = await apiRequest<{ user: AuthUser; tokens: AuthTokens }>('/auth/login', {
        method: 'POST',
        body: parsed.data,
        skipAuth: true,
      });
      setSession(data.user, data.tokens);
      toast.success('Signed in', `Welcome back, ${data.user.username}`);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setServerError(err instanceof ApiError ? err.message : 'Unable to sign in');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen bg-canvas flex items-center justify-center p-4">
      <div className="w-full max-w-sm bg-surface border border-edge rounded-md p-6 space-y-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-accent" aria-hidden="true" />
            <span className="font-mono text-sm font-semibold tracking-wider text-primary">
              CYBER<span className="text-accent">//</span>LAB
            </span>
          </div>
          <h1 className="text-lg font-semibold text-primary">Sign in to workspace</h1>
          <p className="text-xs text-secondary">
            Authorised personnel only. All authentication events are audited.
          </p>
        </div>

        {serverError && (
          <div
            role="alert"
            className="text-xs text-critical bg-critical/10 border border-critical/30 rounded px-3 py-2"
          >
            {serverError}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3.5" noValidate>
          <Input
            label="Email"
            type="email"
            autoComplete="email"
            placeholder="analyst@example.org"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            error={fieldErrors.email}
          />
          <Input
            label="Password"
            type="password"
            autoComplete="current-password"
            placeholder="••••••••••"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            error={fieldErrors.password}
          />
          <Button type="submit" variant="primary" className="w-full" loading={submitting}>
            Sign in
          </Button>
        </form>

        <p className="text-xs text-secondary text-center">
          No account yet?{' '}
          <Link to="/register" className="text-accent hover:underline">
            Create operator account
          </Link>
        </p>
      </div>
    </main>
  );
}
