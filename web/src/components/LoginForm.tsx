import { useState, type FormEvent } from 'react';

interface LoginFormProps {
  onLogin: (token: string) => Promise<void>;
  pending: boolean;
  error: string;
}

export function LoginForm({ onLogin, pending, error }: LoginFormProps) {
  const [token, setToken] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!token.trim()) return;
    await onLogin(token.trim());
    setToken('');
  }

  return (
    <form className="login-form" onSubmit={submit}>
      <label htmlFor="token">Kubernetes Token</label>
      <input
        id="token"
        name="token"
        type="password"
        autoComplete="off"
        required
        value={token}
        onChange={(event) => setToken(event.target.value)}
        placeholder="Paste a bearer token"
      />
      <button type="submit" disabled={pending || !token.trim()}>
        {pending ? 'Signing in…' : 'Sign in'}
      </button>
      {error && <p className="error" role="alert">{error}</p>}
      <p className="hint">The token is sent only to the same-origin TokenReview endpoint and is never stored by this UI.</p>
    </form>
  );
}
