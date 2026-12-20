import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileWarning,
  ShieldCheck,
} from 'lucide-react';
import { confidenceColor } from '../utils/formatters.js';

export default function RootCausePanel({ diagnosis, onEvidenceClick }) {
  const confScore = diagnosis.confidence?.score ?? 0;

  return (
    <div className="space-y-6">
      {/* Three-tier separation: Symptom -> Immediate Failure -> Root Cause */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card p-5 border-t-4 border-t-amber-500">
          <div className="text-xs font-semibold uppercase tracking-wide text-amber-700 mb-1.5">
            Observed Symptom
          </div>
          <p className="text-sm text-slate-800 leading-relaxed">{diagnosis.symptom}</p>
        </div>
        <div className="card p-5 border-t-4 border-t-orange-500">
          <div className="text-xs font-semibold uppercase tracking-wide text-orange-700 mb-1.5">
            Immediate Failure
          </div>
          <p className="text-sm text-slate-800 leading-relaxed">{diagnosis.immediate_failure}</p>
        </div>
        <div className="card p-5 border-t-4 border-t-brand-600">
          <div className="text-xs font-semibold uppercase tracking-wide text-brand-700 mb-1.5">
            Underlying Root Cause
          </div>
          <p className="text-sm font-medium text-slate-900 leading-relaxed">{diagnosis.root_cause}</p>
        </div>
      </div>

      {/* Causal Chain */}
      <div className="card p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-base font-semibold text-slate-900">Causal Propagation Chain</h3>
          <span className="badge bg-emerald-50 text-emerald-700 border border-emerald-200">
            <ShieldCheck className="w-3 h-3" />
            {diagnosis.validation_passed ? 'Evidence Validation Passed' : 'Validation Warnings'}
          </span>
        </div>
        <div className="flex flex-col md:flex-row flex-wrap items-stretch md:items-center gap-3">
          {(diagnosis.causal_chain || []).map((step, idx) => (
            <React.Fragment key={idx}>
              <div className="flex-1 min-w-[200px] rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-800">
                <div className="text-[10px] font-bold uppercase tracking-wider text-brand-600 mb-1">
                  Step {idx + 1}
                </div>
                {step}
              </div>
              {idx < diagnosis.causal_chain.length - 1 && (
                <ArrowRight className="w-4 h-4 text-slate-400 hidden md:block shrink-0" />
              )}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* Confidence + Supporting / Missing / Uncertainties */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="card p-6 space-y-4">
          <h3 className="text-base font-semibold text-slate-900">Confidence & Supporting Evidence</h3>
          <div>
            <div className="flex items-center justify-between text-sm mb-1.5">
              <span className="font-medium text-slate-700">
                Score: <strong className="font-mono">{confScore.toFixed(2)}</strong> ({diagnosis.confidence.level.toUpperCase()})
              </span>
            </div>
            <div className="h-2.5 w-full rounded-full bg-slate-100 overflow-hidden">
              <div
                className={`h-full rounded-full ${confidenceColor(confScore)}`}
                style={{ width: `${Math.round(confScore * 100)}%` }}
              />
            </div>
            <p className="text-xs text-slate-600 mt-2">{diagnosis.confidence.explanation}</p>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
              Grounded Evidence References
            </div>
            {diagnosis.evidence_ids?.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {diagnosis.evidence_ids.map((eid) => (
                  <button
                    key={eid}
                    type="button"
                    onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                    className="font-mono text-xs px-2.5 py-1 rounded bg-brand-50 text-brand-700 border border-brand-200 hover:bg-brand-100 transition"
                  >
                    {eid}
                  </button>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">No direct supporting evidence references available.</p>
            )}
          </div>

          {diagnosis.downstream_consequences?.length > 0 && (
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
                Downstream Consequences
              </div>
              <ul className="space-y-1 text-xs text-slate-700 list-disc list-inside">
                {diagnosis.downstream_consequences.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="card p-6 space-y-4">
          <h3 className="text-base font-semibold text-slate-900">Missing Evidence & Honest Uncertainty</h3>

          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
              <FileWarning className="w-3.5 h-3.5" />
              Missing Telemetry Sources
            </div>
            {diagnosis.missing_evidence?.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {diagnosis.missing_evidence.map((m) => (
                  <span key={m} className="badge bg-amber-50 text-amber-800 border border-amber-200 font-mono">
                    {m}
                  </span>
                ))}
              </div>
            ) : (
              <p className="text-xs text-emerald-700 flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" /> All primary evidence sources present.
              </p>
            )}
          </div>

          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              Uncertainties & Advisories
            </div>
            {diagnosis.uncertainties?.length > 0 ? (
              <ul className="space-y-1.5 text-xs text-slate-700">
                {diagnosis.uncertainties.map((u, idx) => (
                  <li key={idx} className="rounded bg-amber-50 border border-amber-200 px-3 py-2 text-amber-900">
                    {u}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">No major contradictions or uncertainty advisories flagged.</p>
            )}
          </div>

          {diagnosis.validation_warnings?.length > 0 && (
            <div className="rounded-lg bg-slate-50 border border-slate-200 p-3 text-xs text-slate-700">
              <div className="font-semibold mb-1">Security / Validation Notes</div>
              <ul className="list-disc list-inside space-y-0.5">
                {diagnosis.validation_warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
