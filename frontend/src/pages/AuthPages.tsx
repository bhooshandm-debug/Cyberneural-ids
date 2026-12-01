import React, { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { KeyRound, Lock, Mail, Shield, User as UserIcon } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';

const AuthShell: React.FC<{ title: string; subtitle: string; children: React.ReactNode }> = ({
  title,
  subtitle,
  children,
}) => (
  <div className="min-h-screen bg-[#060b19] flex items-center justify-center p-4">
    <div className="w-full max-w-md bg-[#0b1224] border border-slate-800 rounded-2xl p-7 shadow-xl">
      <div className="flex items-center gap-3 mb-6">
        <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/35 flex items-center justify-center text-cyan-400">
          <Shield className="w-5 h-5" />
        </div>
        <div>
          <div className="text-sm font-semibold text-cyan-400">CyberNeural IDS</div>
          <h1 className="text-xl font-bold text-white">{title}</h1>
        </div>
      </div>
      <p className="text-sm text-slate-400 mb-6">{subtitle}</p>
      {children}
    </div>
  </div>
);

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(identifier, password);
      navigate('/');
    } catch (err: any) {
      setError(err.message || 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      title="Security Operations Sign In"
      subtitle="Authenticate with your SOC credentials to access intrusion telemetry and anomaly analytics."
    >
      {error && (
        <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">
          {error}
        </div>
      )}
      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Email or Username</label>
          <div className="relative">
            <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="text"
              required
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              placeholder="analyst@cyberneural.local"
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
          <div className="relative">
            <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <div className="flex items-center justify-between text-xs">
          <Link to="/forgot-password" className="text-cyan-400 hover:text-cyan-300">
            Forgot password?
          </Link>
          <Link to="/register" className="text-slate-400 hover:text-white">
            Create account
          </Link>
        </div>
        <button
          type="submit"
          disabled={submitting}
          className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white font-semibold text-sm transition-colors"
        >
          {submitting ? 'Verifying Credentials...' : 'Sign In'}
        </button>
      </form>

      <div className="mt-6 pt-5 border-t border-slate-800 text-xs text-slate-400">
        Authorized access only. All login attempts and security actions are audit-logged.
      </div>
    </AuthShell>
  );
};

export const RegisterPage: React.FC = () => {
  const navigate = useNavigate();
  const [form, setForm] = useState({ username: '', email: '', full_name: '', password: '' });
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await apiRequest('/api/auth/register', { method: 'POST', body: JSON.stringify(form) });
      setSuccess('Account created! Redirecting to login...');
      setTimeout(() => navigate('/login'), 1200);
    } catch (err: any) {
      setError(err.message || 'Registration failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      title="Analyst Registration"
      subtitle="Create a CyberNeural IDS account. Passwords require 8+ chars with uppercase, lowercase, and a digit."
    >
      {error && <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>}
      {success && <div className="mb-4 p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-300">{success}</div>}
      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
          <input
            type="text"
            required
            value={form.full_name}
            onChange={(e) => setForm({ ...form, full_name: e.target.value })}
            className="w-full px-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
          <div className="relative">
            <UserIcon className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="text"
              required
              value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
          <div className="relative">
            <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="email"
              required
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
          <div className="relative">
            <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="password"
              required
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <button
          type="submit"
          disabled={submitting}
          className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white font-semibold text-sm transition-colors"
        >
          {submitting ? 'Creating Account...' : 'Create Account'}
        </button>
        <div className="text-center text-xs text-slate-400">
          Already registered? <Link to="/login" className="text-cyan-400 hover:text-cyan-300">Sign in</Link>
        </div>
      </form>
    </AuthShell>
  );
};

export const ForgotPasswordPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [message, setMessage] = useState('');
  const [devToken, setDevToken] = useState('');
  const [error, setError] = useState('');

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      const res = await apiRequest<{ message: string; dev_reset_token?: string }>(
        '/api/auth/forgot-password',
        { method: 'POST', body: JSON.stringify({ email }) },
      );
      setMessage(res.message);
      if (res.dev_reset_token) setDevToken(res.dev_reset_token);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <AuthShell title="Forgot Password" subtitle="Enter your registered email to request a time-limited password reset token.">
      {error && <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>}
      {message && <div className="mb-4 p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-300">{message}</div>}
      {devToken && (
        <div className="mb-4 p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-xs text-cyan-200 space-y-2">
          <div className="font-semibold">Local Dev Reset Preview Token:</div>
          <div className="break-all font-mono">{devToken}</div>
          <Link to={`/reset-password?token=${encodeURIComponent(devToken)}`} className="inline-block text-cyan-400 underline">
            Proceed to Reset Password →
          </Link>
        </div>
      )}
      <form onSubmit={onSubmit} className="space-y-4">
        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Registered email address"
          className="w-full px-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
        />
        <button type="submit" className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm">
          Request Reset Token
        </button>
        <div className="text-center text-xs text-slate-400">
          <Link to="/login" className="text-cyan-400">Back to Sign In</Link>
        </div>
      </form>
    </AuthShell>
  );
};

export const ResetPasswordPage: React.FC = () => {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [token, setToken] = useState(params.get('token') || '');
  const [newPassword, setNewPassword] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const res = await apiRequest<{ message: string }>(
        '/api/auth/reset-password',
        { method: 'POST', body: JSON.stringify({ token, new_password: newPassword }) },
      );
      setMessage(res.message);
      setTimeout(() => navigate('/login'), 1300);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <AuthShell title="Reset Password" subtitle="Provide your reset token and choose a strong new password.">
      {error && <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>}
      {message && <div className="mb-4 p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-300">{message}</div>}
      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Reset Token</label>
          <div className="relative">
            <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
            <input
              type="text"
              required
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="w-full pl-10 pr-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
            />
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">New Password</label>
          <input
            type="password"
            required
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="w-full px-3 py-2.5 rounded-lg bg-[#060b19] border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm text-white"
          />
        </div>
        <button type="submit" className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm">
          Update Password
        </button>
      </form>
    </AuthShell>
  );
};
