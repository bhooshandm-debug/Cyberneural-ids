import React, { useEffect, useState } from 'react';
import { LogOut, Save, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';

export const SettingsPage: React.FC = () => {
  const { user, refreshUser, logout } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [theme, setTheme] = useState(user?.theme_preference || 'dark-navy');
  const [notifyCritical, setNotifyCritical] = useState(Boolean(user?.notify_critical));
  const [notifyEmail, setNotifyEmail] = useState(Boolean(user?.notify_email));
  const [passwords, setPasswords] = useState({ current_password: '', new_password: '' });
  const [loginHistory, setLoginHistory] = useState<any[]>([]);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    apiRequest<{ items: any[] }>('/api/auth/login-history')
      .then((res) => setLoginHistory(res.items || []))
      .catch(() => {});
  }, []);

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      await apiRequest('/api/auth/profile', {
        method: 'PUT',
        body: JSON.stringify({
          full_name: fullName,
          theme_preference: theme,
          notify_critical: notifyCritical,
          notify_email: notifyEmail,
        }),
      });
      await refreshUser();
      setMessage('Profile & notification settings saved.');
    } catch (err: any) {
      setError(err.message);
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      const res = await apiRequest<{ message: string }>('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify(passwords),
      });
      setPasswords({ current_password: '', new_password: '' });
      setMessage(res.message);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Settings & User Profile</h1>
        <p className="text-sm text-slate-400">Manage account details, security credentials, preferences, and sign-in activity.</p>
      </div>

      {error && <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>}
      {message && <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-300">{message}</div>}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <form onSubmit={saveProfile} className="bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-white">Profile & Preferences</h2>
          <div className="text-xs text-slate-400">
            Account: <span className="text-white">{user?.email}</span> ({user?.role})
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Full Name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Theme Preference</label>
            <select
              value={theme}
              onChange={(e) => setTheme(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
            >
              <option value="dark-navy">Dark Navy (Default)</option>
              <option value="midnight">Midnight Slate</option>
              <option value="high-contrast">High Contrast</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={notifyCritical}
              onChange={(e) => setNotifyCritical(e.target.checked)}
              className="accent-cyan-500"
            />
            Show critical threat notifications in dashboard header
          </label>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={notifyEmail}
              onChange={(e) => setNotifyEmail(e.target.checked)}
              className="accent-cyan-500"
            />
            Enable email alert digest preference
          </label>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold inline-flex items-center gap-2"
          >
            <Save className="w-3.5 h-3.5" /> Save Preferences
          </button>
        </form>

        <form onSubmit={changePassword} className="bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-white">Change Password</h2>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Current Password</label>
            <input
              type="password"
              required
              value={passwords.current_password}
              onChange={(e) => setPasswords({ ...passwords, current_password: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">New Password</label>
            <input
              type="password"
              required
              value={passwords.new_password}
              onChange={(e) => setPasswords({ ...passwords, new_password: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
            />
          </div>
          <div className="flex items-center justify-between pt-2">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white text-xs font-semibold inline-flex items-center gap-2 border border-slate-700"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" /> Update Password
            </button>
            <button
              type="button"
              onClick={() => logout()}
              className="px-3 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign Out
            </button>
          </div>
        </form>
      </div>

      {/* Personal Login History */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Your Recent Login History</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">Details</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loginHistory.map((h) => (
                <tr key={h.id}>
                  <td className="py-2 pr-4">
                    <span className={h.success ? 'text-emerald-400' : 'text-rose-400'}>
                      {h.success ? 'Success' : 'Failed'}
                    </span>
                  </td>
                  <td className="py-2 pr-4 font-mono">{h.ip_address}</td>
                  <td className="py-2 pr-4 text-slate-300">{h.reason}</td>
                  <td className="py-2 text-slate-400">{new Date(h.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
