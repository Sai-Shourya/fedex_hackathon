import React from 'react';
import { CheckCircle2, Clock, HelpCircle, XCircle } from 'lucide-react';
import { hypothesisBadgeClass } from '../utils/formatters.js';

function statusIcon(status) {
  switch (status) {
    case 'supported':
      return <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />;
    case 'rejected':
      return <XCircle className="w-4 h-4 text-rose-600 shrink-0" />;
    case 'inconclusive':
      return <HelpCircle className="w-4 h-4 text-amber-600 shrink-0" />;
    default:
      return <Clock className="w-4 h-4 text-slate-400 shrink-0" />;
  }
}

export default function HypothesisPanel({ hypotheses = [], contradictions = [], onEvidenceClick }) {
  return (
    <div className="space-y-6">
      <div className="card p-6">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Evaluated Root-Cause Hypotheses</h3>
            <p className="text-xs text-slate-500">
              Each hypothesis was generated from the active playbook and verified against retrieved evidence.
            </p>
          </div>
          <span className="text-xs font-medium text-slate-500">{hypotheses.length} hypotheses</span>
        </div>

        <div className="space-y-3">
          {hypotheses.map((hyp) => (
            <div key={hyp.hypothesis_id} className="rounded-lg border border-slate-200 p-4 hover:border-slate-300 transition">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2.5 min-w-0">
                  {statusIcon(hyp.status)}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-500">{hyp.hypothesis_id}</span>
                      <span className={`badge ${hypothesisBadgeClass(hyp.status)}`}>
                        {hyp.status.toUpperCase()}
                      </span>
                      <span className="text-xs text-slate-400 font-mono">
                        playbook: {hyp.source_playbook}
                      </span>
                    </div>
                    <p className="text-sm font-medium text-slate-900 mt-1">{hyp.description}</p>
                    <p className="text-xs text-slate-600 mt-1">{hyp.reasoning}</p>
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-xs text-slate-500">Score</div>
                  <div className="text-base font-bold font-mono text-slate-900">{Math.round((hyp.score || 0) * 100)}%</div>
                </div>
              </div>

              {(hyp.evidence_ids?.length > 0 || hyp.contradicting_evidence_ids?.length > 0) && (
                <div className="mt-3 pt-2.5 border-t border-slate-100 flex flex-wrap gap-3 text-xs">
                  {hyp.evidence_ids?.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-slate-500">Supporting:</span>
                      {hyp.evidence_ids.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                          className="font-mono px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-100"
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                  )}
                  {hyp.contradicting_evidence_ids?.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-slate-500">Conflicting / Non-causal:</span>
                      {hyp.contradicting_evidence_ids.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                          className="font-mono px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 hover:bg-rose-100"
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {contradictions.length > 0 && (
        <div className="card p-6 border-amber-200 bg-amber-50/40">
          <h3 className="text-base font-semibold text-amber-900 mb-3">
            Cross-Source Contradictions Detected ({contradictions.length})
          </h3>
          <div className="space-y-2.5">
            {contradictions.map((c) => (
              <div key={c.contradiction_id} className="rounded-lg bg-white border border-amber-200 p-3 text-sm">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono font-semibold text-amber-800">{c.contradiction_id}</span>
                  <span className="font-mono text-slate-500">component: {c.component}</span>
                </div>
                <p className="text-slate-800 text-xs">{c.description}</p>
                <div className="flex gap-1.5 mt-2">
                  {c.evidence_ids.map((eid) => (
                    <button
                      key={eid}
                      type="button"
                      onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                      className="font-mono text-xs px-1.5 py-0.5 rounded bg-amber-100 text-amber-900"
                    >
                      {eid}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
