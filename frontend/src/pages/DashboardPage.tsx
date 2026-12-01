import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SeverityBadge } from '../components/SeverityBadge';
import { apiRequest } from '../lib/api';

const CHART_COLORS = ['#06b6d4', '#3b82f6', '#f59e0b', '#ef4444', '#10b981', '#8b5cf6'];

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statView, setStatView] = useState<'daily' | 'weekly'>('daily');

  useEffect(() => {
    apiRequest('/api/dashboard/overview')
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 text-sm">
        Loading CyberNeural IDS telemetry...
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-4 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-sm">
        Failed to load dashboard overview: {error}
      </div>
    );
  }

  const kpis = data.kpis;
  const mon = data.monitoring_status;
  const activeModel = data.active_model;
  const periodStats = statView === 'daily' ? data.daily_stats : data.weekly_stats;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Security Operations Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time database telemetry from CNN-LSTM Autoencoder network flow scans.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0b1224] border border-slate-800 text-xs text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            Model: {activeModel ? `${activeModel.version_tag} (${activeModel.architecture})` : 'Not Loaded'}
          </span>
          <Link
            to="/monitoring"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition-colors"
          >
            Analyze Traffic <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Flows Analyzed</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white">{kpis.total_packets_analyzed.toLocaleString()}</div>
          <div className="text-[11px] text-slate-400 mt-1">{kpis.total_scans} completed scans</div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Attacks & Anomalies</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-rose-400">{kpis.total_attacks_detected.toLocaleString()}</div>
          <div className="text-[11px] text-slate-400 mt-1">{kpis.threat_percentage}% of total traffic</div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Normal Traffic</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-400">{kpis.normal_percentage}%</div>
          <div className="text-[11px] text-slate-400 mt-1">Within validation MSE threshold</div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Suspicious Traffic</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-amber-400">{kpis.suspicious_percentage}%</div>
          <div className="text-[11px] text-slate-400 mt-1">Near reconstruction boundary</div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Critical Threats</span>
            <AlertTriangle className="w-4 h-4 text-rose-500" />
          </div>
          <div className="text-2xl font-bold text-white">{kpis.critical_threats.toLocaleString()}</div>
          <div className="text-[11px] text-rose-300 mt-1">{kpis.unresolved_alerts} unresolved alerts</div>
        </div>

        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Monitoring Status</span>
            <CheckCircle2 className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-sm font-semibold text-sky-300 mt-1">{mon.mode}</div>
          <div className="text-[11px] text-slate-400 mt-1">
            Live capture: {mon.live_capture_active ? 'Active' : 'Inactive (Offline CSV)'}
          </div>
        </div>
      </div>

      {kpis.total_packets_analyzed === 0 ? (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-10 text-center space-y-3">
          <Activity className="w-10 h-10 text-cyan-400 mx-auto" />
          <h2 className="text-lg font-semibold text-white">No Network Traffic Analyzed Yet</h2>
          <p className="text-sm text-slate-400 max-w-lg mx-auto">
            Upload a network flow dataset or run our safe built-in sample dataset in Traffic Monitoring to generate
            real CNN-LSTM Autoencoder detections, charts, and security alerts.
          </p>
          <Link
            to="/monitoring"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold"
          >
            Go to Traffic Monitoring <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      ) : (
        <>
          {/* Traffic Timeline + Attack Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-[#0b1224] border border-slate-800 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-white mb-4">Network Traffic & Threat Timeline</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.traffic_timeline}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="normal" stackId="1" stroke="#10b981" fill="#10b98133" name="Normal" />
                    <Area type="monotone" dataKey="suspicious" stackId="1" stroke="#f59e0b" fill="#f59e0b33" name="Suspicious" />
                    <Area type="monotone" dataKey="threats" stackId="1" stroke="#ef4444" fill="#ef444444" name="Threats" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-white mb-4">Attack / Category Distribution</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data.attack_distribution}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={45}
                      outerRadius={80}
                      paddingAngle={2}
                    >
                      {data.attack_distribution.map((_: any, idx: number) => (
                        <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Severity Distribution + Daily/Weekly Attack Stats */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-white mb-4">Threat Severity Distribution</h2>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.severity_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                    <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} name="Flows" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-sm font-semibold text-white">Daily & Weekly Attack Statistics</h2>
                <div className="inline-flex rounded-lg bg-[#060b19] border border-slate-800 p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setStatView('daily')}
                    className={`px-2.5 py-1 rounded-md ${
                      statView === 'daily' ? 'bg-cyan-600 text-white' : 'text-slate-400'
                    }`}
                  >
                    Daily
                  </button>
                  <button
                    type="button"
                    onClick={() => setStatView('weekly')}
                    className={`px-2.5 py-1 rounded-md ${
                      statView === 'weekly' ? 'bg-cyan-600 text-white' : 'text-slate-400'
                    }`}
                  >
                    Weekly
                  </button>
                </div>
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={periodStats}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="period" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                    <Bar dataKey="normal" fill="#10b981" name="Normal" />
                    <Bar dataKey="suspicious" fill="#f59e0b" name="Suspicious" />
                    <Bar dataKey="attacks" fill="#ef4444" name="Attacks/Anomalies" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Security Alerts */}
          <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-sm font-semibold text-white">Recent Security Alerts</h2>
              <Link to="/alerts" className="text-xs text-cyan-400 hover:text-cyan-300">
                View all alerts →
              </Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 pr-4">Alert</th>
                    <th className="py-2.5 pr-4">Severity</th>
                    <th className="py-2.5 pr-4">Protocol</th>
                    <th className="py-2.5 pr-4">Anomaly Score</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.recent_alerts.map((alert: any) => (
                    <tr key={alert.id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-4 font-medium text-slate-200">{alert.title}</td>
                      <td className="py-2.5 pr-4"><SeverityBadge severity={alert.severity} /></td>
                      <td className="py-2.5 pr-4 uppercase text-slate-300">{alert.protocol}</td>
                      <td className="py-2.5 pr-4 font-mono text-cyan-300">{alert.anomaly_score}</td>
                      <td className="py-2.5 pr-4">
                        <span className={alert.is_resolved ? 'text-emerald-400' : 'text-rose-400'}>
                          {alert.is_resolved ? 'Resolved' : 'Unresolved'}
                        </span>
                      </td>
                      <td className="py-2.5 text-slate-400">{new Date(alert.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {data.recent_alerts.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-6 text-center text-slate-400">
                        No alerts generated in recent scans.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
