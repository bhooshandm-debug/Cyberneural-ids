import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Search, X } from 'lucide-react';
import { DetectionStatusBadge, SeverityBadge } from '../components/SeverityBadge';
import { apiRequest } from '../lib/api';

export const ThreatsPage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('All');
  const [status, setStatus] = useState('All');
  const [trafficClass, setTrafficClass] = useState('All');
  const [scanId, setScanId] = useState('');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('anomaly_score');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<any>(null);

  useEffect(() => {
    setLoading(true);
    const params = new URLSearchParams({
      page: String(page),
      per_page: '15',
      severity,
      status,
      traffic_class: trafficClass,
      sort_by: sortBy,
      sort_dir: sortDir,
    });
    if (search.trim()) params.set('search', search.trim());
    if (scanId) params.set('scan_id', scanId);

    apiRequest(`/api/threats?${params.toString()}`)
      .then((res) => {
        setItems(res.items || []);
        setTotal(res.total || 0);
        setPages(Math.max(1, res.pages || 1));
        setScans(res.scans || []);
      })
      .finally(() => setLoading(false));
  }, [page, severity, status, trafficClass, scanId, search, sortBy, sortDir]);

  const toggleSort = (field: string) => {
    if (sortBy === field) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(field);
      setSortDir('desc');
    }
    setPage(1);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Threat Detection & Classification</h1>
        <p className="text-sm text-slate-400">
          Distinguishes unsupervised <strong className="text-amber-300">Anomaly Detection</strong> (CNN-LSTM reconstruction error) from{' '}
          <strong className="text-rose-300">Confirmed Attack Category</strong> identification.
        </p>
      </div>

      {/* Filter Bar */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="lg:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Search Attack ID, IP, protocol, category..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white focus:border-cyan-400 focus:outline-none"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => { setSeverity(e.target.value); setPage(1); }}
          className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
        >
          {['All', 'Critical', 'High', 'Medium', 'Low', 'Normal'].map((s) => (
            <option key={s} value={s}>Severity: {s}</option>
          ))}
        </select>

        <select
          value={status}
          onChange={(e) => { setStatus(e.target.value); setPage(1); }}
          className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
        >
          {['All', 'Confirmed Attack Category', 'Anomaly Detected', 'Suspicious Behavior', 'Normal'].map((s) => (
            <option key={s} value={s}>Status: {s}</option>
          ))}
        </select>

        <select
          value={trafficClass}
          onChange={(e) => { setTrafficClass(e.target.value); setPage(1); }}
          className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
        >
          {['All', 'Potential Malicious', 'Anomalous', 'Suspicious', 'Normal'].map((c) => (
            <option key={c} value={c}>Class: {c}</option>
          ))}
        </select>

        <select
          value={scanId}
          onChange={(e) => { setScanId(e.target.value); setPage(1); }}
          className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
        >
          <option value="">All Scans</option>
          {scans.map((s) => (
            <option key={s.id} value={s.id}>{s.scan_uid}</option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#060b19]/80 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3 px-4 cursor-pointer" onClick={() => toggleSort('attack_id')}>Attack ID</th>
                <th className="py-3 px-4 cursor-pointer" onClick={() => toggleSort('detection_timestamp')}>Timestamp</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Destination IP</th>
                <th className="py-3 px-4 cursor-pointer" onClick={() => toggleSort('protocol')}>Protocol</th>
                <th className="py-3 px-4">Attack Category</th>
                <th className="py-3 px-4 cursor-pointer" onClick={() => toggleSort('anomaly_score')}>Anomaly Score</th>
                <th className="py-3 px-4 cursor-pointer" onClick={() => toggleSort('severity')}>Severity</th>
                <th className="py-3 px-4">Detection Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr><td colSpan={9} className="py-10 text-center text-slate-400">Loading detections...</td></tr>
              ) : items.length === 0 ? (
                <tr><td colSpan={9} className="py-10 text-center text-slate-400">No matching detections found.</td></tr>
              ) : (
                items.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelected(row)}
                    className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{row.attack_id}</td>
                    <td className="py-2.5 px-4 text-slate-400">{new Date(row.detection_timestamp).toLocaleString()}</td>
                    <td className="py-2.5 px-4 text-slate-300">{row.source_ip}</td>
                    <td className="py-2.5 px-4 text-slate-300">{row.destination_ip}</td>
                    <td className="py-2.5 px-4 uppercase">{row.protocol}</td>
                    <td className="py-2.5 px-4 font-medium text-white">{row.attack_category}</td>
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{row.anomaly_score}</td>
                    <td className="py-2.5 px-4"><SeverityBadge severity={row.severity} /></td>
                    <td className="py-2.5 px-4"><DetectionStatusBadge status={row.detection_status} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <span>Showing page {page} of {pages} ({total.toLocaleString()} total flows)</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="p-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              type="button"
              disabled={page >= pages}
              onClick={() => setPage((p) => p + 1)}
              className="p-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Inspection Modal */}
      {selected && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0b1224] border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-white font-mono">{selected.attack_id}</h3>
              <button type="button" onClick={() => setSelected(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div><span className="text-slate-400">Severity:</span> <SeverityBadge severity={selected.severity} /></div>
              <div><span className="text-slate-400">Status:</span> <DetectionStatusBadge status={selected.detection_status} /></div>
              <div><span className="text-slate-400">Traffic Class:</span> <span className="text-white">{selected.traffic_class}</span></div>
              <div><span className="text-slate-400">Category:</span> <span className="text-white">{selected.attack_category}</span></div>
              <div><span className="text-slate-400">Anomaly Score (MSE):</span> <span className="font-mono text-cyan-300">{selected.anomaly_score}</span></div>
              <div><span className="text-slate-400">Threshold Used:</span> <span className="font-mono text-white">{selected.threshold_used}</span></div>
              <div><span className="text-slate-400">Protocol / Service:</span> <span className="text-white">{selected.protocol} / {selected.service}</span></div>
              <div>
                <span className="text-slate-400">Classifier Confidence:</span>{' '}
                <span className="text-white">{selected.classifier_confidence !== null ? `${(selected.classifier_confidence * 100).toFixed(1)}%` : 'N/A'}</span>
              </div>
            </div>
            <pre className="p-3 rounded-lg bg-[#060b19] border border-slate-800 text-xs text-slate-300 overflow-x-auto">
              {JSON.stringify(selected.details, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
