import { Shield } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { z } from 'zod';
import { Button, Input } from '@/components/ui';
import { ApiError, apiRequest } from '@/lib/api';
import { useAuthStore, type AuthTokens, type AuthUser } from '@/stores/authStore';
import { toast } from '@/stores/toastStore';

const registerSchema = z.object({
  username: z
    .string()
    .min(3, 'Username must be at least 3 characters')
    .max(40, 'Username must be at most 40 characters')
    .regex(/^[a-zA-Z0-9._-]+$/, 'Use letters, numbers, dots, underscores, or hyphens'),
  email: z.string().email('Enter a valid email address'),
  password: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .regex(/[A-Z]/, 'Include at least one uppercase letter')
    .regex(/[a-z]/, 'Include at least one lowercase letter')
    .regex(/\d/, 'Include at least one number')
    .regex(/[^A-Za-z0-9]/, 'Include at least one special character'),
});

export function RegisterPage() {
  const navigate = useNavigate();
  const setSession = useAuthStore((s) => s.setSession);

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState<{
    username?: string;
    email?: string;
    password?: string;
  }>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const parsed = registerSchema.safeParse({ username, email, password });
    if (!parsed.success) {
      const errs = parsed.error.flatten().fieldErrors;
      setFieldErrors({
        username: errs.username?.[0],
        email: errs.email?.[0],
        password: errs.password?.[0],
      });
      return;
    }
    setFieldErrors({});
    setSubmitting(true);
    try {
      const data = await apiRequest<{ user: AuthUser; tokens: AuthTokens }>('/auth/register', {
        method: 'POST',
        body: parsed.data,
        skipAuth: true,
      });
      setSession(data.user, data.tokens);
      toast.success('Account created', `Signed in as ${data.user.username} (${data.user.role})`);
      navigate('/', { replace: true });
    } catch (err) {
      setServerError(err instanceof ApiError ? err.message : 'Unable to register account');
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
          <h1 className="text-lg font-semibold text-primary">Create operator account</h1>
          <p className="text-xs text-secondary">
            The first registered operator is assigned the administrator role.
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
            label="Username"
            autoComplete="username"
            placeholder="j.doe"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            error={fieldErrors.username}
          />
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
            autoComplete="new-password"
            placeholder="Min 10 chars, mixed case, digit, symbol"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            error={fieldErrors.password}
          />
          <Button type="submit" variant="primary" className="w-full" loading={submitting}>
            Create account
          </Button>
        </form>

        <p className="text-xs text-secondary text-center">
          Already registered?{' '}
          <Link to="/login" className="text-accent hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </main>
  );
}
