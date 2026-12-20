import React, { useState } from 'react';
import { Check, Copy, Download, FileCode, FileText, GitCommit } from 'lucide-react';
import { downloadTextFile, formatTimestamp } from '../utils/formatters.js';

export default function OutputViewer({ data }) {
  const [view, setView] = useState('report');
  const [copied, setCopied] = useState(false);

  const jsonString = JSON.stringify(data, null, 2);
  const reportText = data.human_readable_report || '';
  const trace = data.investigation?.trace || [];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(view === 'json' ? jsonString : reportText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="card p-6 space-y-4">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1 w-fit">
          <button
            type="button"
            onClick={() => setView('report')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              view === 'report' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            Human-Readable Report
          </button>
          <button
            type="button"
            onClick={() => setView('json')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              view === 'json' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FileCode className="w-3.5 h-3.5" />
            Structured JSON
          </button>
          <button
            type="button"
            onClick={() => setView('trace')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              view === 'trace' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitCommit className="w-3.5 h-3.5" />
            Investigation Trace ({trace.length})
          </button>
        </div>

        <div className="flex items-center gap-2">
          {view !== 'trace' && (
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          )}
          <button
            type="button"
            onClick={() =>
              downloadTextFile(`${data.incident_id}_diagnosis.json`, jsonString, 'application/json')
            }
            className="inline-flex items-center gap-1.5 rounded-lg bg-brand-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-brand-700"
          >
            <Download className="w-3.5 h-3.5" />
            Download JSON
          </button>
          <button
            type="button"
            onClick={() =>
              downloadTextFile(`${data.incident_id}_report.md`, reportText, 'text/markdown')
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="w-3.5 h-3.5" />
            Download Report
          </button>
        </div>
      </div>

      {view === 'report' && (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-5 font-mono text-xs text-slate-800 whitespace-pre-wrap leading-relaxed max-h-[560px] overflow-y-auto">
          {reportText}
        </div>
      )}

      {view === 'json' && (
        <pre className="rounded-lg bg-slate-950 p-5 font-mono text-xs text-emerald-300 overflow-auto max-h-[560px]">
          {jsonString}
        </pre>
      )}

      {view === 'trace' && (
        <div className="space-y-3">
          {trace.map((step, idx) => (
            <div key={idx} className="rounded-lg border border-slate-200 p-3.5 bg-slate-50/70 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                <div className="flex items-center gap-2">
                  <span className="badge bg-brand-100 text-brand-800 font-mono">Iter {step.iteration}</span>
                  <span className="font-semibold text-slate-900 uppercase">{step.stage.replace(/_/g, ' ')}</span>
                  {step.tool_name && (
                    <span className="font-mono text-slate-500">tools: {step.tool_name}</span>
                  )}
                </div>
                <span className="font-mono text-slate-400">{formatTimestamp(step.timestamp)}</span>
              </div>
              <p className="text-slate-800 font-medium">{step.action}</p>
              <p className="text-slate-600 mt-0.5">Reason: {step.reason}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
