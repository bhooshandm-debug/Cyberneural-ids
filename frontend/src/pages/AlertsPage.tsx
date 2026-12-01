import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCheck, CheckCircle2, Search, X } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';

export const AlertsPage: React.FC = () => {
  const { refreshAlertBadge } = useAuth();
  const [items, setItems] = useState<any[]>([]);
  const [resolvedTab, setResolvedTab] = useState<'false' | 'true'>('false');
  const [severity, setSeverity] = useState('All');
  const [search, setSearch] = useState('');
  const [unresolvedCount, setUnresolvedCount] = useState(0);
  const [criticalCount, setCriticalCount] = useState(0);
  const [selected, setSelected] = useState<any>(null);
  const [note, setNote] = useState('');
  const [confirmBulk, setConfirmBulk] = useState(false);

  const loadAlerts = async () => {
    const params = new URLSearchParams({
      resolved: resolvedTab,
      severity,
      per_page: '30',
    });
    if (search.trim()) params.set('search', search.trim());
    const res = await apiRequest(`/api/alerts?${params.toString()}`);
    setItems(res.items || []);
    setUnresolvedCount(res.unresolved_count || 0);
    setCriticalCount(res.critical_unresolved_count || 0);
  };

  useEffect(() => {
    void loadAlerts();
  }, [resolvedTab, severity, search]);

  const resolveSingle = async (id: number, resolutionNote: string) => {
    await apiRequest(`/api/alerts/${id}/resolve`, {
      method: 'PATCH',
      body: JSON.stringify({ note: resolutionNote || 'Reviewed and resolved' }),
    });
    setSelected(null);
    setNote('');
    await Promise.all([loadAlerts(), refreshAlertBadge()]);
  };

  const handleBulkResolve = async () => {
    await apiRequest('/api/alerts/resolve-all', {
      method: 'POST',
      body: JSON.stringify({ severity }),
    });
    setConfirmBulk(false);
    await Promise.all([loadAlerts(), refreshAlertBadge()]);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Security Alert Center</h1>
          <p className="text-sm text-slate-400">
            Automatically triggered when CNN-LSTM Autoencoder reconstruction error exceeds validation thresholds.
          </p>
        </div>
        {resolvedTab === 'false' && unresolvedCount > 0 && (
          <button
            type="button"
            onClick={() => setConfirmBulk(true)}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white border border-slate-700"
          >
            <CheckCheck className="w-4 h-4 text-emerald-400" />
            Resolve All ({severity === 'All' ? unresolvedCount : severity})
          </button>
        )}
      </div>

      {criticalCount > 0 && (
        <div className="p-4 rounded-xl bg-rose-500/15 border border-rose-500/35 flex items-center gap-3 text-sm text-rose-200">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
          <span>
            <strong>{criticalCount} Critical threat alert(s)</strong> currently require immediate analyst review.
          </span>
        </div>
      )}

      {/* Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0b1224] border border-slate-800 rounded-xl p-3">
        <div className="inline-flex rounded-lg bg-[#060b19] border border-slate-800 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setResolvedTab('false')}
            className={`px-3 py-1.5 rounded-md font-medium ${
              resolvedTab === 'false' ? 'bg-cyan-600 text-white' : 'text-slate-400'
            }`}
          >
            Active / Unresolved ({unresolvedCount})
          </button>
          <button
            type="button"
            onClick={() => setResolvedTab('true')}
            className={`px-3 py-1.5 rounded-md font-medium ${
              resolvedTab === 'true' ? 'bg-cyan-600 text-white' : 'text-slate-400'
            }`}
          >
            Alert History (Resolved)
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search alerts..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
          >
            {['All', 'Critical', 'High', 'Medium'].map((s) => (
              <option key={s} value={s}>Severity: {s}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Alert List */}
      <div className="space-y-3">
        {items.map((alert) => (
          <div
            key={alert.id}
            className="bg-[#0b1224] border border-slate-800 hover:border-slate-700 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <SeverityBadge severity={alert.severity} />
                <span className="text-sm font-semibold text-white">{alert.title}</span>
              </div>
              <p className="text-xs text-slate-400">{alert.description}</p>
              <div className="text-[11px] text-slate-500">
                {new Date(alert.created_at).toLocaleString()} · Score: <span className="font-mono text-cyan-300">{alert.anomaly_score}</span>
                {alert.is_resolved && ` · Resolved by ${alert.resolved_by}: ${alert.resolution_note}`}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setSelected(alert)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
              >
                Details
              </button>
              {!alert.is_resolved && (
                <button
                  type="button"
                  onClick={() => resolveSingle(alert.id, 'Marked resolved from Alert Center')}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-xs font-medium text-emerald-300 flex items-center gap-1"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" /> Resolve
                </button>
              )}
            </div>
          </div>
        ))}
        {items.length === 0 && (
          <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-10 text-center text-sm text-slate-400">
            No alerts match your current filter.
          </div>
        )}
      </div>

      {/* Details & Resolve Modal */}
      {selected && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0b1224] border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <SeverityBadge severity={selected.severity} />
              <button type="button" onClick={() => setSelected(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <h3 className="text-base font-bold text-white">{selected.title}</h3>
            <p className="text-xs text-slate-300">{selected.description}</p>
            <div className="text-xs text-slate-400 space-y-1">
              <div>Protocol: <span className="text-white uppercase">{selected.protocol}</span></div>
              <div>Source IP: <span className="text-white">{selected.source_ip}</span></div>
              <div>Destination IP: <span className="text-white">{selected.destination_ip}</span></div>
              <div>Timestamp: <span className="text-white">{new Date(selected.created_at).toLocaleString()}</span></div>
            </div>
            {!selected.is_resolved && (
              <div className="space-y-3 pt-2">
                <input
                  type="text"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Optional analyst resolution note..."
                  className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={() => resolveSingle(selected.id, note)}
                  className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
                >
                  Confirm Resolve Alert
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Bulk Confirm Dialog */}
      {confirmBulk && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0b1224] border border-slate-700 rounded-2xl max-w-sm w-full p-6 space-y-4">
            <h3 className="text-base font-bold text-white">Resolve Filtered Alerts?</h3>
            <p className="text-xs text-slate-400">
              This will mark all unresolved alerts ({severity}) as resolved and record an audit log entry.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmBulk(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleBulkResolve}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
              >
                Confirm
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
