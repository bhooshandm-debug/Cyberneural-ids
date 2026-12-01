import React, { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiRequest } from '../lib/api';

const COLORS = ['#06b6d4', '#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'];

export const AnalyticsPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [days, setDays] = useState<string>('30');
  const [scanId, setScanId] = useState<string>('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    const params = new URLSearchParams();
    if (days !== 'all') params.set('days', days);
    if (scanId) params.set('scan_id', scanId);
    apiRequest(`/api/analytics?${params.toString()}`)
      .then(setData)
      .finally(() => setLoading(false));
  }, [days, scanId]);

  if (loading || !data) {
    return <div className="p-8 text-center text-sm text-slate-400">Loading threat analytics...</div>;
  }

  const mp = data.model_performance || {};
  const lossData = (mp.training_history?.loss || []).map((loss: number, i: number) => ({
    epoch: `E${i + 1}`,
    train_loss: Number(loss.toFixed(5)),
    val_loss: Number((mp.training_history?.val_loss?.[i] ?? loss).toFixed(5)),
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Threat & Model Analytics</h1>
          <p className="text-sm text-slate-400">
            Interactive telemetry across traffic trends, protocols, endpoints, anomaly distributions, and CNN-LSTM evaluation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={days}
            onChange={(e) => setDays(e.target.value)}
            className="px-3 py-2 rounded-lg bg-[#0b1224] border border-slate-700 text-xs text-white"
          >
            <option value="7">Last 7 Days</option>
            <option value="30">Last 30 Days</option>
            <option value="all">All History</option>
          </select>
          <select
            value={scanId}
            onChange={(e) => setScanId(e.target.value)}
            className="px-3 py-2 rounded-lg bg-[#0b1224] border border-slate-700 text-xs text-white"
          >
            <option value="">All Scans</option>
            {data.available_scans?.map((s: any) => (
              <option key={s.id} value={s.id}>{s.scan_uid}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Attack Trends & Traffic Volume */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Attack Trends Over Scans / Time</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="scan_uid" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend />
                <Line type="monotone" dataKey="malicious" stroke="#ef4444" name="Potential Malicious" strokeWidth={2} />
                <Line type="monotone" dataKey="anomalous" stroke="#f59e0b" name="Anomalous" strokeWidth={2} />
                <Line type="monotone" dataKey="suspicious" stroke="#38bdf8" name="Suspicious" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Traffic Volume Analysis</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="scan_uid" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend />
                <Bar dataKey="normal" stackId="a" fill="#10b981" name="Normal" />
                <Bar dataKey="suspicious" stackId="a" fill="#f59e0b" name="Suspicious" />
                <Bar dataKey="anomalous" stackId="a" fill="#f97316" name="Anomalous" />
                <Bar dataKey="malicious" stackId="a" fill="#ef4444" name="Malicious" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Protocol, Severity, Live Anomaly Score Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Protocol Distribution</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={data.protocol_distribution} dataKey="count" nameKey="protocol" cx="50%" cy="50%" outerRadius={75}>
                  {data.protocol_distribution.map((_: any, i: number) => (
                    <Cell key={i} fill={COLORS[i % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Threat Severity Comparison</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_comparison}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Scanned Anomaly Score Distribution</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.anomaly_score_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="range" stroke="#94a3b8" fontSize={10} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="count" fill="#38bdf8" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Source IP, Destination IP, and Network Service Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {[
          { title: 'Source IP Analysis', rows: data.source_ip_analysis, key: 'ip' },
          { title: 'Destination IP Analysis', rows: data.destination_ip_analysis, key: 'ip' },
          { title: 'Network Service Analysis', rows: data.service_analysis, key: 'service' },
        ].map((panel) => (
          <div key={panel.title} className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
            <h2 className="text-sm font-semibold text-white mb-3">{panel.title}</h2>
            <div className="space-y-2 text-xs">
              {panel.rows.length === 0 ? (
                <div className="text-slate-500">No scan records available.</div>
              ) : (
                panel.rows.slice(0, 6).map((r: any, i: number) => (
                  <div key={i} className="flex items-center justify-between py-1 border-b border-slate-800/70">
                    <span className="font-mono text-slate-300 truncate">{r[panel.key]}</span>
                    <span className="text-cyan-400 font-semibold">{r.count.toLocaleString()}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        ))}
      </div>

      {/* CNN-LSTM Autoencoder Model Performance Analysis */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-white">CNN-LSTM Autoencoder Model Evaluation</h2>
            <p className="text-xs text-slate-400">
              Held-out test metrics from version {data.active_model?.version_tag || 'N/A'} · Threshold:{' '}
              <span className="font-mono text-cyan-300">{mp.threshold?.toFixed(5)}</span>
            </p>
          </div>
          {mp.labeled_evaluation && (
            <div className="flex flex-wrap gap-3 text-xs">
              <div className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-800">Accuracy: <strong className="text-emerald-400">{(mp.accuracy * 100).toFixed(2)}%</strong></div>
              <div className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-800">Precision: <strong className="text-cyan-300">{mp.precision}</strong></div>
              <div className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-800">Recall: <strong className="text-cyan-300">{mp.recall}</strong></div>
              <div className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-800">F1: <strong className="text-cyan-300">{mp.f1_score}</strong></div>
              <div className="px-3 py-1.5 rounded-lg bg-[#060b19] border border-slate-800">ROC-AUC: <strong className="text-sky-400">{mp.roc_auc}</strong></div>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Reconstruction Error Visualization */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-3">Reconstruction Error (Normal vs Anomalous)</h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={mp.reconstruction_error_histogram || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bin_label" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  <Legend />
                  <Bar dataKey="normal_count" fill="#10b981" name="Normal" />
                  <Bar dataKey="anomalous_count" fill="#ef4444" name="Anomalous" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* ROC Curve */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-3">ROC Curve (Test Partition)</h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={mp.roc_curve || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="fpr" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  <Area type="monotone" dataKey="tpr" stroke="#06b6d4" fill="#06b6d433" name="TPR" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Training Loss + Confusion Matrix */}
          <div className="space-y-4">
            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2">Training & Validation MSE Loss</h3>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={lossData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="epoch" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#94a3b8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 11 }} />
                    <Line type="monotone" dataKey="train_loss" stroke="#38bdf8" dot={false} name="Train Loss" />
                    <Line type="monotone" dataKey="val_loss" stroke="#10b981" dot={false} name="Val Loss" />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {mp.confusion_matrix && (
              <div>
                <h3 className="text-xs font-semibold text-slate-300 mb-2">Held-Out Confusion Matrix</h3>
                <div className="grid grid-cols-2 gap-2 text-center text-xs">
                  <div className="p-2 rounded bg-emerald-500/10 border border-emerald-500/30">
                    <div className="text-slate-400">True Normal</div>
                    <div className="font-bold text-emerald-300">{mp.confusion_matrix[0][0].toLocaleString()}</div>
                  </div>
                  <div className="p-2 rounded bg-amber-500/10 border border-amber-500/30">
                    <div className="text-slate-400">False Positive</div>
                    <div className="font-bold text-amber-300">{mp.confusion_matrix[0][1].toLocaleString()}</div>
                  </div>
                  <div className="p-2 rounded bg-orange-500/10 border border-orange-500/30">
                    <div className="text-slate-400">False Negative</div>
                    <div className="font-bold text-orange-300">{mp.confusion_matrix[1][0].toLocaleString()}</div>
                  </div>
                  <div className="p-2 rounded bg-cyan-500/10 border border-cyan-500/30">
                    <div className="text-slate-400">True Anomaly</div>
                    <div className="font-bold text-cyan-300">{mp.confusion_matrix[1][1].toLocaleString()}</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
