import React, { useEffect, useState } from 'react';
import { ArrowLeftRight, Download, FileSpreadsheet, FileText, PlusCircle } from 'lucide-react';
import { apiRequest } from '../lib/api';

export const ReportsPage: React.FC = () => {
  const [reports, setReports] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>('');
  const [scanA, setScanA] = useState<string>('');
  const [scanB, setScanB] = useState<string>('');
  const [comparison, setComparison] = useState<any>(null);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');

  const loadReports = async () => {
    try {
      const res = await apiRequest<{ reports: any[]; scans: any[] }>('/api/reports');
      setReports(res.reports || []);
      setScans(res.scans || []);
      if (res.scans?.length > 0 && !selectedScanId) {
        setSelectedScanId(String(res.scans[0].id));
        setScanA(String(res.scans[0].id));
        if (res.scans.length > 1) setScanB(String(res.scans[1].id));
      }
    } catch (err: any) {
      setError(err.message);
    }
  };

  useEffect(() => {
    void loadReports();
  }, []);

  const generatePdf = async () => {
    setGenerating(true);
    setError('');
    try {
      await apiRequest('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ scan_id: selectedScanId ? Number(selectedScanId) : undefined }),
      });
      await loadReports();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setGenerating(false);
    }
  };

  const runCompare = async () => {
    if (!scanA || !scanB) return;
    setError('');
    try {
      const res = await apiRequest(`/api/reports/compare?scan_a=${scanA}&scan_b=${scanB}`);
      setComparison(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Security Reports & Exports</h1>
        <p className="text-sm text-slate-400">
          Generate PDF executive reports, export CSV scan detections, download model evaluations, and compare historical scans.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">{error}</div>
      )}

      {/* Action Bar */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 flex flex-wrap items-end gap-4">
        <div className="flex-1 min-w-[220px]">
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Target Scan</label>
          <select
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
          >
            {scans.length === 0 ? (
              <option value="">No scans available yet</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scan_uid} — {s.dataset_name} ({s.total_flows} flows)
                </option>
              ))
            )}
          </select>
        </div>

        <button
          type="button"
          disabled={generating || scans.length === 0}
          onClick={generatePdf}
          className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center gap-2"
        >
          <PlusCircle className="w-4 h-4" />
          {generating ? 'Building PDF...' : 'Generate PDF Report'}
        </button>

        <a
          href={selectedScanId && Number.isFinite(Number(selectedScanId)) ? `/api/reports/export/csv?scan_id=${Number(selectedScanId)}` : '#'}
          className={`px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white flex items-center gap-2 border border-slate-700 ${
            !selectedScanId ? 'pointer-events-none opacity-50' : ''
          }`}
        >
          <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
          Export CSV Detections
        </a>

        <a
          href="/api/reports/export/model-evaluation"
          className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white flex items-center gap-2 border border-slate-700"
        >
          <Download className="w-4 h-4 text-sky-400" />
          Model Evaluation JSON
        </a>
      </div>

      {/* Previous Generated Reports */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white">Generated PDF Security Reports</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Report Title</th>
                <th className="py-2 pr-4">Flows</th>
                <th className="py-2 pr-4">Threats</th>
                <th className="py-2 pr-4">Created By</th>
                <th className="py-2 pr-4">Date</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 pr-4 font-medium text-white flex items-center gap-2">
                    <FileText className="w-4 h-4 text-cyan-400" /> {r.title}
                  </td>
                  <td className="py-2.5 pr-4">{r.summary?.total_flows ?? '—'}</td>
                  <td className="py-2.5 pr-4 text-rose-400">{r.summary?.threats ?? '—'}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{r.created_by}</td>
                  <td className="py-2.5 pr-4 text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="py-2.5">
                    <a
                      href={`/api/reports/${Number(r.id)}/download`}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/20 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-600/30"
                    >
                      <Download className="w-3.5 h-3.5" /> PDF
                    </a>
                  </td>
                </tr>
              ))}
              {reports.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-400">
                    No PDF reports generated yet. Select a scan above and click Generate PDF Report.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Historical Scan Comparison */}
      <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white">Compare Historical Scans</h2>
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={scanA}
            onChange={(e) => setScanA(e.target.value)}
            className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>Scan A: {s.scan_uid} ({s.dataset_name})</option>
            ))}
          </select>
          <ArrowLeftRight className="w-4 h-4 text-slate-400" />
          <select
            value={scanB}
            onChange={(e) => setScanB(e.target.value)}
            className="px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-xs text-white"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>Scan B: {s.scan_uid} ({s.dataset_name})</option>
            ))}
          </select>
          <button
            type="button"
            disabled={!scanA || !scanB}
            onClick={runCompare}
            className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white border border-slate-700"
          >
            Compare Scans
          </button>
        </div>

        {comparison && (
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 pt-2">
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800 text-xs">
              <div className="text-slate-400">Flow Delta (B - A)</div>
              <div className="text-lg font-bold text-white">{comparison.delta.total_flows}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800 text-xs">
              <div className="text-slate-400">Threat Count Delta</div>
              <div className="text-lg font-bold text-rose-400">{comparison.delta.threats}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800 text-xs">
              <div className="text-slate-400">Critical Delta</div>
              <div className="text-lg font-bold text-amber-400">{comparison.delta.critical}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800 text-xs">
              <div className="text-slate-400">Avg Anomaly Score Delta</div>
              <div className="text-lg font-bold text-cyan-300 font-mono">{comparison.delta.avg_anomaly_score}</div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
