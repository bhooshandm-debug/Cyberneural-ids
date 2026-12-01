import React, { useEffect, useState } from 'react';
import { CheckCircle2, Cpu, Database, Server, Shield, Trash2, Users } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { apiRequest } from '../lib/api';

type TabKey = 'users' | 'models' | 'datasets' | 'login_history' | 'audit' | 'health';

export const AdminPage: React.FC = () => {
  const [tab, setTab] = useState<TabKey>('users');
  const [users, setUsers] = useState<any[]>([]);
  const [models, setModels] = useState<any[]>([]);
  const [datasets, setDatasets] = useState<any[]>([]);
  const [loginHistory, setLoginHistory] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);
  const [trainingDatasetId, setTrainingDatasetId] = useState('');
  const [epochs, setEpochs] = useState(8);
  const [training, setTraining] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [confirmDeleteDs, setConfirmDeleteDs] = useState<any>(null);

  const loadAll = async () => {
    try {
      const [uRes, mRes, dRes, lhRes, aRes, hRes] = await Promise.all([
        apiRequest('/api/admin/users'),
        apiRequest('/api/admin/models'),
        apiRequest('/api/admin/datasets'),
        apiRequest('/api/admin/login-history'),
        apiRequest('/api/admin/audit-logs'),
        apiRequest('/api/admin/health'),
      ]);
      setUsers(uRes.users || []);
      setModels(mRes.items || []);
      setDatasets(dRes.items || []);
      setLoginHistory(lhRes.items || []);
      setAuditLogs(aRes.items || []);
      setHealth(hRes);
    } catch (err: any) {
      setError(err.message);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const updateUser = async (id: number, patch: Record<string, any>) => {
    setError('');
    try {
      await apiRequest(`/api/admin/users/${id}`, { method: 'PATCH', body: JSON.stringify(patch) });
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const activateModel = async (id: number) => {
    setError('');
    try {
      await apiRequest(`/api/admin/models/${id}/activate`, { method: 'POST' });
      setMessage('Active CNN-LSTM Autoencoder model version updated.');
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const trainModel = async (e: React.FormEvent) => {
    e.preventDefault();
    setTraining(true);
    setError('');
    setMessage('');
    try {
      const res = await apiRequest<{ model: any }>('/api/admin/models/train', {
        method: 'POST',
        body: JSON.stringify({
          dataset_id: trainingDatasetId ? Number(trainingDatasetId) : undefined,
          epochs,
        }),
      });
      setMessage(`Trained and activated new model version ${res.model.version_tag}.`);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setTraining(false);
    }
  };

  const deleteDataset = async (id: number) => {
    try {
      await apiRequest(`/api/admin/datasets/${id}`, { method: 'DELETE' });
      setConfirmDeleteDs(null);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Administration Console</h1>
        <p className="text-sm text-slate-400">
          Role-restricted control plane for user access, dataset governance, ML model versions, audit trails, and system health.
        </p>
      </div>

      {error && <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>}
      {message && <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-sm text-emerald-300">{message}</div>}

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 bg-[#0b1224] border border-slate-800 rounded-xl p-2 text-xs">
        {[
          { key: 'users', label: 'Users & Roles', icon: Users },
          { key: 'models', label: 'ML Model Versions', icon: Cpu },
          { key: 'datasets', label: 'Datasets', icon: Database },
          { key: 'login_history', label: 'Login History', icon: Shield },
          { key: 'audit', label: 'Audit Logs', icon: Shield },
          { key: 'health', label: 'System Health & Security Events', icon: Server },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key as TabKey)}
              className={`px-3 py-2 rounded-lg font-medium flex items-center gap-2 transition-colors ${
                tab === item.key ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {item.label}
            </button>
          );
        })}
      </div>

      {tab === 'users' && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 pr-4">Username</th>
                <th className="py-2.5 pr-4">Email</th>
                <th className="py-2.5 pr-4">Role</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5 pr-4">Last Login</th>
                <th className="py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-4 font-semibold text-white">{u.username}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{u.email}</td>
                  <td className="py-2.5 pr-4">
                    <select
                      value={u.role}
                      onChange={(e) => updateUser(u.id, { role: e.target.value })}
                      className="px-2 py-1 rounded bg-[#060b19] border border-slate-700 text-xs text-white"
                    >
                      <option value="user">user</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td className="py-2.5 pr-4">
                    <span className={u.is_active ? 'text-emerald-400' : 'text-rose-400'}>
                      {u.is_active ? 'Active' : 'Deactivated'}
                    </span>
                  </td>
                  <td className="py-2.5 pr-4 text-slate-400">
                    {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                  </td>
                  <td className="py-2.5">
                    <button
                      type="button"
                      onClick={() => updateUser(u.id, { is_active: !u.is_active })}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-white"
                    >
                      {u.is_active ? 'Deactivate' : 'Activate'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'models' && (
        <div className="space-y-6">
          <form onSubmit={trainModel} className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 flex flex-wrap items-end gap-4">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Training Dataset</label>
              <select
                value={trainingDatasetId}
                onChange={(e) => setTrainingDatasetId(e.target.value)}
                className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
              >
                <option value="">Default Raw Benchmark (data/raw)</option>
                {datasets.map((d) => (
                  <option key={d.id} value={d.id}>{d.name} ({d.row_count} rows)</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Epochs</label>
              <input
                type="number"
                min={3}
                max={30}
                value={epochs}
                onChange={(e) => setEpochs(Number(e.target.value))}
                className="w-24 px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
              />
            </div>
            <button
              type="submit"
              disabled={training}
              className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold"
            >
              {training ? 'Training CNN-LSTM Autoencoder...' : 'Train New Model Version'}
            </button>
          </form>

          <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Version</th>
                  <th className="py-2 pr-4">Architecture</th>
                  <th className="py-2 pr-4">Threshold</th>
                  <th className="py-2 pr-4">Accuracy / ROC-AUC</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {models.map((m) => (
                  <tr key={m.id}>
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{m.version_tag}</td>
                    <td className="py-2.5 pr-4">{m.architecture}</td>
                    <td className="py-2.5 pr-4 font-mono">{m.anomaly_threshold?.toFixed(5)}</td>
                    <td className="py-2.5 pr-4">
                      {m.metrics?.labeled_evaluation
                        ? `${(m.metrics.accuracy * 100).toFixed(2)}% / ${m.metrics.roc_auc}`
                        : 'Unsupervised'}
                    </td>
                    <td className="py-2.5 pr-4">
                      {m.is_active ? (
                        <span className="text-emerald-400 font-semibold flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Active
                        </span>
                      ) : (
                        <span className="text-slate-400">Standby</span>
                      )}
                    </td>
                    <td className="py-2.5">
                      {!m.is_active && (
                        <button
                          type="button"
                          onClick={() => activateModel(m.id)}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-white"
                        >
                          Activate
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'datasets' && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Format</th>
                <th className="py-2 pr-4">Rows</th>
                <th className="py-2 pr-4">Columns</th>
                <th className="py-2 pr-4">Uploaded By</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {datasets.map((d) => (
                <tr key={d.id}>
                  <td className="py-2.5 pr-4 font-medium text-white">{d.name}</td>
                  <td className="py-2.5 pr-4 uppercase">{d.file_format}</td>
                  <td className="py-2.5 pr-4">{d.row_count.toLocaleString()}</td>
                  <td className="py-2.5 pr-4">{d.column_count}</td>
                  <td className="py-2.5 pr-4">{d.uploaded_by}</td>
                  <td className="py-2.5">
                    {!d.is_sample && (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteDs(d)}
                        className="text-rose-400 hover:text-rose-300 inline-flex items-center gap-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" /> Delete
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'login_history' && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Email Attempted</th>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">Result</th>
                <th className="py-2 pr-4">Reason</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loginHistory.map((item) => (
                <tr key={item.id}>
                  <td className="py-2 pr-4 text-white">{item.email_attempted}</td>
                  <td className="py-2 pr-4 font-mono text-slate-300">{item.ip_address}</td>
                  <td className="py-2 pr-4">
                    <span className={item.success ? 'text-emerald-400' : 'text-rose-400'}>
                      {item.success ? 'Success' : 'Failed'}
                    </span>
                  </td>
                  <td className="py-2 pr-4 text-slate-400">{item.reason}</td>
                  <td className="py-2 text-slate-400">{new Date(item.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'audit' && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">User</th>
                <th className="py-2 pr-4">Action</th>
                <th className="py-2 pr-4">Resource</th>
                <th className="py-2 pr-4">Details</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2 pr-4 text-white">{log.username}</td>
                  <td className="py-2 pr-4 font-mono text-cyan-300">{log.action}</td>
                  <td className="py-2 pr-4 text-slate-300">{log.resource}</td>
                  <td className="py-2 pr-4 text-slate-400">{log.details}</td>
                  <td className="py-2 text-slate-400">{new Date(log.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'health' && health && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4 text-xs">
              <div className="text-slate-400">Database</div>
              <div className="text-base font-bold text-emerald-400 mt-1">
                {health.database.status} ({health.database.dialect})
              </div>
            </div>
            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4 text-xs">
              <div className="text-slate-400">TensorFlow Engine</div>
              <div className="text-base font-bold text-cyan-300 mt-1">v{health.ml_engine.tensorflow_version}</div>
            </div>
            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4 text-xs">
              <div className="text-slate-400">Active Model</div>
              <div className="text-base font-bold text-white mt-1">{health.ml_engine.active_model || 'None'}</div>
            </div>
            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4 text-xs">
              <div className="text-slate-400">Free Disk Space</div>
              <div className="text-base font-bold text-white mt-1">{health.storage.free_gb} GB</div>
            </div>
          </div>

          <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">Latest Security Events</h3>
            <div className="space-y-2 text-xs">
              {health.security_events.map((ev: any) => (
                <div key={ev.id} className="flex items-center justify-between py-2 border-b border-slate-800/70">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="text-slate-200">{ev.title}</span>
                  </div>
                  <span className="text-slate-400">{new Date(ev.created_at).toLocaleString()}</span>
                </div>
              ))}
              {health.security_events.length === 0 && (
                <div className="text-slate-400">No security events logged yet.</div>
              )}
            </div>
          </div>
        </div>
      )}

      {confirmDeleteDs && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0b1224] border border-slate-700 rounded-2xl max-w-sm w-full p-6 space-y-4">
            <h3 className="text-base font-bold text-white">Delete Dataset?</h3>
            <p className="text-xs text-slate-400">
              Remove <strong>{confirmDeleteDs.name}</strong> from storage? Existing scan summaries remain in history.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteDs(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => deleteDataset(confirmDeleteDs.id)}
                className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-semibold text-white"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
