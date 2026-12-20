import React from 'react';
import { AlertCircle, Clock } from 'lucide-react';
import { formatTimestamp } from '../utils/formatters.js';

export default function InvestigationTimeline({ timeline = [], untimestampedIds = [], onEvidenceClick }) {
  return (
    <div className="card p-6 space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-base font-semibold text-slate-900">Incident Timeline</h3>
          <p className="text-xs text-slate-500">
            Strictly ordered from retrieved evidence timestamps — missing timestamps are never fabricated.
          </p>
        </div>
        <span className="text-xs text-slate-500">{timeline.length} event(s)</span>
      </div>

      {timeline.length === 0 ? (
        <div className="rounded-lg bg-slate-50 border border-dashed border-slate-300 p-6 text-center text-sm text-slate-500">
          No timestamped evidence records available to build a chronological timeline.
        </div>
      ) : (
        <ol className="relative border-l-2 border-brand-100 ml-3 space-y-5">
          {timeline.map((evt, idx) => (
            <li key={`${evt.timestamp}-${idx}`} className="ml-6">
              <span className="absolute -left-[9px] flex h-4 w-4 items-center justify-center rounded-full bg-brand-600 ring-4 ring-white" />
              <div className="rounded-lg border border-slate-200 bg-white p-3.5 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-1">
                  <span className="inline-flex items-center gap-1 font-mono font-semibold text-brand-700">
                    <Clock className="w-3.5 h-3.5" />
                    {formatTimestamp(evt.timestamp)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className="badge bg-slate-100 text-slate-700 font-mono">{evt.component}</span>
                    <span className="badge bg-brand-50 text-brand-700">{evt.source}</span>
                  </div>
                </div>
                <p className="text-sm text-slate-800">{evt.event}</p>
                {evt.evidence_ids?.length > 0 && (
                  <div className="flex gap-1.5 mt-2">
                    {evt.evidence_ids.map((eid) => (
                      <button
                        key={eid}
                        type="button"
                        onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                        className="font-mono text-xs px-1.5 py-0.5 rounded bg-brand-50 text-brand-700 border border-brand-200 hover:bg-brand-100"
                      >
                        {eid}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </li>
          ))}
        </ol>
      )}

      {untimestampedIds.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
          <div className="flex items-center gap-1.5 font-semibold mb-1.5">
            <AlertCircle className="w-4 h-4 shrink-0" />
            Untimestamped Evidence Preserved ({untimestampedIds.length})
          </div>
          <p className="text-amber-800 mb-2">
            These records lacked valid timestamps and were intentionally kept out of the timeline instead of inventing dates:
          </p>
          <div className="flex flex-wrap gap-1.5">
            {untimestampedIds.map((eid) => (
              <button
                key={eid}
                type="button"
                onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                className="font-mono px-2 py-0.5 rounded bg-white border border-amber-300 text-amber-900 hover:bg-amber-100"
              >
                {eid}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
