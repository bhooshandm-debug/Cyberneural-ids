import React from 'react';

const SEVERITY_STYLES: Record<string, string> = {
  Critical: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  Low: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  Normal: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
};

const STATUS_STYLES: Record<string, string> = {
  'Confirmed Attack Category': 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  'Anomaly Detected': 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  'Suspicious Behavior': 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  Normal: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => (
  <span
    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
      SEVERITY_STYLES[severity] || 'bg-slate-700/40 text-slate-300 border-slate-600'
    }`}
  >
    {severity}
  </span>
);

export const DetectionStatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-medium border ${
      STATUS_STYLES[status] || 'bg-slate-700/40 text-slate-300 border-slate-600'
    }`}
  >
    {status}
  </span>
);
