import React, { useEffect, useState } from 'react';
import { Activity, CheckCircle, Database, Info, Play, UploadCloud } from 'lucide-react';
import { DetectionStatusBadge, SeverityBadge } from '../components/SeverityBadge';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';

export const MonitoringPage: React.FC = () => {
  const { refreshAlertBadge } = useAuth();
  const [statusData, setStatusData] = useState<any>(null);
  const [datasets, setDatasets] = useState<any[]>([]);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadedDataset, setUploadedDataset] = useState<any>(null);
  const [threshold, setThreshold] = useState<string>('');
  const [progressMsg, setProgressMsg] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [scanResult, setScanResult] = useState<any>(null);

  const loadMetadata = async () => {
    try {
      const [s, d] = await Promise.all([
        apiRequest('/api/monitoring/status'),
        apiRequest('/api/monitoring/datasets'),
      ]);
      setStatusData(s);
      setDatasets(d.items || []);
      if (s.active_model && !threshold) {
        setThreshold(String(Number(s.active_model.anomaly_threshold).toFixed(5)));
      }
    } catch (err: any) {
      setError(err.message);
    }
  };

  useEffect(() => {
    void loadMetadata();
  }, []);

  const handleUploadAndAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;
    setError('');
    setLoading(true);
    setProgressMsg('Validating dataset format & feature schema...');
    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      const upRes = await apiRequest<{ dataset: any }>('/api/monitoring/upload', {
        method: 'POST',
        body: formData,
      });
      setUploadedDataset(upRes.dataset);

      setProgressMsg('Running CNN-LSTM Autoencoder sequence reconstruction...');
      const scanRes = await apiRequest('/api/monitoring/analyze', {
        method: 'POST',
        body: JSON.stringify({
          dataset_id: upRes.dataset.id,
          threshold: threshold ? Number(threshold) : undefined,
        }),
      });
      setScanResult(scanRes);
      await Promise.all([loadMetadata(), refreshAlertBadge()]);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
      setProgressMsg('');
    }
  };

  const handleAnalyzeExisting = async (params: { dataset_id?: number; sample_key?: string }) => {
    setError('');
    setLoading(true);
    setProgressMsg('Running CNN-LSTM Autoencoder inference...');
    try {
      const scanRes = await apiRequest('/api/monitoring/analyze', {
        method: 'POST',
        body: JSON.stringify({
          ...params,
          threshold: threshold ? Number(threshold) : undefined,
        }),
      });
      setScanResult(scanRes);
      await Promise.all([loadMetadata(), refreshAlertBadge()]);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
      setProgressMsg('');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Network Traffic Monitoring</h1>
        <p className="text-sm text-slate-400">
          Upload authorized network-flow datasets or analyze safe demonstration samples using the trained CNN-LSTM Autoencoder.
        </p>
      </div>

      {/* Honest Offline vs Capture Banner */}
      {statusData && (
        <div className="bg-[#0b1224] border border-cyan-500/30 rounded-xl p-4 flex items-start gap-3">
          <Info className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
          <div className="text-xs text-slate-300 space-y-1">
            <div className="font-semibold text-white">
              Active Mode: {statusData.capture.mode}
            </div>
            <p className="text-slate-400">{statusData.capture.note}</p>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Upload & Analyze Panel */}
        <form
          onSubmit={handleUploadAndAnalyze}
          className="lg:col-span-2 bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">Upload Network Flow Dataset</h2>
            <span className="text-xs text-slate-400">CSV, ARFF, Parquet, TXT (Max 100 MB)</span>
          </div>

          <label className="block border-2 border-dashed border-slate-700 hover:border-cyan-500/60 rounded-xl p-8 text-center cursor-pointer transition-colors bg-[#060b19]/60">
            <UploadCloud className="w-9 h-9 text-cyan-400 mx-auto mb-2" />
            <div className="text-sm font-medium text-white">
              {selectedFile ? selectedFile.name : 'Click to select a network traffic dataset'}
            </div>
            <div className="text-xs text-slate-400 mt-1">
              {selectedFile
                ? `${(selectedFile.size / (1024 * 1024)).toFixed(2)} MB ready for validation`
                : 'Supports NSL-KDD, KDD99, CICFlowMeter CSV/Parquet, and Weka ARFF files'}
            </div>
            <input
              type="file"
              accept=".csv,.arff,.parquet,.txt"
              className="hidden"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Anomaly Threshold (Reconstruction MSE)
              </label>
              <input
                type="number"
                step="0.001"
                min="0.001"
                value={threshold}
                onChange={(e) => setThreshold(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#060b19] border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={!selectedFile || loading}
              className="py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 transition-colors"
            >
              <Activity className="w-4 h-4" />
              {loading ? 'Analyzing...' : 'Validate & Analyze Dataset'}
            </button>
          </div>

          {loading && (
            <div className="space-y-2 pt-2">
              <div className="text-xs text-cyan-300">{progressMsg}</div>
              <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
                <div className="h-full bg-cyan-500 animate-pulse w-3/4 rounded-full" />
              </div>
            </div>
          )}
        </form>

        {/* Safe Sample Datasets */}
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-white">Safe Demonstration Samples</h2>
          <p className="text-xs text-slate-400">
            Run instant CNN-LSTM Autoencoder evaluation on verified local sample flows without uploading external files.
          </p>
          <div className="space-y-2.5">
            {statusData?.samples?.map((s: any) => (
              <button
                key={s.key}
                type="button"
                disabled={loading}
                onClick={() => handleAnalyzeExisting({ sample_key: s.key })}
                className="w-full text-left p-3 rounded-lg bg-[#060b19] border border-slate-800 hover:border-cyan-500/50 transition-colors flex items-center justify-between gap-2"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-200">{s.label}</div>
                  <div className="text-[11px] text-slate-400">{(s.size_bytes / 1024).toFixed(1)} KB</div>
                </div>
                <Play className="w-4 h-4 text-cyan-400 shrink-0" />
              </button>
            ))}
          </div>

          {datasets.length > 0 && (
            <div className="pt-3 border-t border-slate-800">
              <div className="text-xs font-semibold text-slate-300 mb-2">Previously Uploaded Datasets</div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto">
                {datasets.slice(0, 6).map((ds) => (
                  <div
                    key={ds.id}
                    className="flex items-center justify-between text-xs p-2 rounded bg-[#060b19] border border-slate-800/70"
                  >
                    <span className="truncate text-slate-300 max-w-[160px]" title={ds.name}>
                      {ds.name} ({ds.row_count} rows)
                    </span>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => handleAnalyzeExisting({ dataset_id: ds.id })}
                      className="text-cyan-400 hover:text-cyan-300 font-medium shrink-0"
                    >
                      Rescan
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Uploaded Dataset Schema Info */}
      {uploadedDataset && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-5 flex flex-wrap items-center gap-6 text-xs">
          <div className="flex items-center gap-2 text-emerald-400 font-semibold">
            <CheckCircle className="w-4 h-4" /> Dataset Validated
          </div>
          <div><span className="text-slate-400">Name:</span> <span className="text-white">{uploadedDataset.name}</span></div>
          <div><span className="text-slate-400">Rows:</span> <span className="text-white">{uploadedDataset.row_count.toLocaleString()}</span></div>
          <div><span className="text-slate-400">Columns:</span> <span className="text-white">{uploadedDataset.column_count}</span></div>
          <div><span className="text-slate-400">Labels Included:</span> <span className="text-white">{uploadedDataset.has_label_column ? 'Yes' : 'No'}</span></div>
        </div>
      )}

      {/* Prediction Results */}
      {scanResult && (
        <div className="bg-[#0b1224] border border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">
                Scan Complete: <span className="text-cyan-400 font-mono">{scanResult.scan.scan_uid}</span>
              </h2>
              <p className="text-xs text-slate-400">
                Processed {scanResult.scan.total_flows.toLocaleString()} flows in {scanResult.scan.duration_ms} ms ·{' '}
                {scanResult.alerts_generated} alerts created.
              </p>
            </div>
            <Database className="w-5 h-5 text-cyan-400" />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800">
              <div className="text-xs text-slate-400">Normal</div>
              <div className="text-lg font-bold text-emerald-400">{scanResult.scan.normal_count}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800">
              <div className="text-xs text-slate-400">Suspicious</div>
              <div className="text-lg font-bold text-amber-400">{scanResult.scan.suspicious_count}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800">
              <div className="text-xs text-slate-400">Anomalous</div>
              <div className="text-lg font-bold text-orange-400">{scanResult.scan.anomalous_count}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800">
              <div className="text-xs text-slate-400">Potential Malicious</div>
              <div className="text-lg font-bold text-rose-400">{scanResult.scan.malicious_count}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#060b19] border border-slate-800">
              <div className="text-xs text-slate-400">Max AE Score</div>
              <div className="text-lg font-bold text-cyan-300 font-mono">{scanResult.scan.max_anomaly_score}</div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Attack ID</th>
                  <th className="py-2 pr-4">Protocol</th>
                  <th className="py-2 pr-4">Attack Category</th>
                  <th className="py-2 pr-4">Anomaly Score (MSE)</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2">Detection Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scanResult.sample_detections.map((d: any) => (
                  <tr key={d.id}>
                    <td className="py-2 pr-4 font-mono text-slate-300">{d.attack_id}</td>
                    <td className="py-2 pr-4 uppercase">{d.protocol}</td>
                    <td className="py-2 pr-4">{d.attack_category}</td>
                    <td className="py-2 pr-4 font-mono text-cyan-300">{d.anomaly_score}</td>
                    <td className="py-2 pr-4"><SeverityBadge severity={d.severity} /></td>
                    <td className="py-2"><DetectionStatusBadge status={d.detection_status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
