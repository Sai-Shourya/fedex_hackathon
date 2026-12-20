import React, { useEffect, useState } from 'react';
import { BookOpen, Layers } from 'lucide-react';
import { api } from '../services/api.js';

export default function PlaybooksPage() {
  const [playbooks, setPlaybooks] = useState([]);
  const [rules, setRules] = useState(null);

  useEffect(() => {
    api.listPlaybooks().then((r) => setPlaybooks(r.playbooks || [])).catch(() => {});
    api.getSeverityRules().then(setRules).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900">Failure-Class Playbooks & Rules</h1>
        <p className="text-sm text-slate-500">
          Configuration-driven investigation templates loaded from <code className="font-mono">config/failure_classes.yaml</code>.
          Add a new failure class by adding a YAML entry without rewriting the engine.
        </p>
      </div>

      {rules && (
        <div className="card p-5">
          <div className="flex items-center gap-2 mb-3">
            <Layers className="w-4 h-4 text-accent-500" />
            <h2 className="text-sm font-semibold text-slate-900">Severity Scoring Thresholds (0–100)</h2>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            {Object.entries(rules.thresholds || {}).map(([level, minScore]) => (
              <div key={level} className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                <div className="font-semibold uppercase text-slate-700">{level}</div>
                <div className="font-mono text-lg font-bold text-slate-900 mt-0.5">&ge; {minScore} pts</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {playbooks.map((pb) => (
          <div key={pb.id} className="card p-5 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-brand-600 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">{pb.display_name}</h3>
                  <span className="font-mono text-[11px] text-slate-500">{pb.id}</span>
                </div>
              </div>
              {pb.id === 'unknown_fallback' && (
                <span className="badge bg-amber-100 text-amber-800 border border-amber-200">Fallback</span>
              )}
            </div>
            <p className="text-xs text-slate-600">{pb.description}</p>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                Evidence Sources
              </div>
              <div className="flex flex-wrap gap-1">
                {(pb.relevant_evidence_sources || []).map((s) => (
                  <span key={s} className="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-100 text-slate-700">
                    {s}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                Initial Checks
              </div>
              <ul className="list-disc list-inside text-xs text-slate-600 space-y-0.5">
                {(pb.initial_checks || []).slice(0, 3).map((chk, idx) => (
                  <li key={idx}>{chk}</li>
                ))}
              </ul>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
