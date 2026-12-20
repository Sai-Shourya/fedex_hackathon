import React from 'react';
import {
  Activity,
  Clock,
  Cpu,
  ShieldCheck,
  Target,
} from 'lucide-react';
import {
  confidenceColor,
  formatLabel,
  severityBadgeClass,
  statusBadgeClass,
} from '../utils/formatters.js';

export default function IncidentSummary({ data }) {
  const { incident_id, detection, diagnosis, execution_metadata } = data;
  const confScore = diagnosis?.confidence?.score ?? 0;

  return (
    <div className="card p-6 bg-gradient-to-r from-white via-white to-brand-50/40">
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
        <div className="space-y-2 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold px-2.5 py-0.5 rounded bg-slate-900 text-white">
              {incident_id}
            </span>
            <span className={`badge ${statusBadgeClass(detection.classification_status)}`}>
              {formatLabel(detection.classification_status)}
            </span>
            <span className={`badge ${severityBadgeClass(detection.severity)}`}>
              {formatLabel(detection.severity)} Severity ({detection.severity_score}/100)
            </span>
            <span className="badge bg-emerald-50 text-emerald-700 border border-emerald-200">
              <ShieldCheck className="w-3 h-3" />
              Read-Only
            </span>
          </div>
          <h1 className="text-xl font-bold text-slate-900 break-words">{diagnosis.symptom}</h1>
          <p className="text-sm text-slate-600">{detection.business_impact}</p>
        </div>

        {/* Confidence Ring / Meter Card */}
        <div className="shrink-0 rounded-xl border border-slate-200 bg-white px-4 py-3 min-w-[200px]">
          <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
            <span className="font-medium uppercase tracking-wide">Confidence</span>
            <span className="font-semibold text-slate-800 uppercase">{diagnosis.confidence.level}</span>
          </div>
          <div className="text-2xl font-bold text-slate-900">{Math.round(confScore * 100)}%</div>
          <div className="mt-2 h-2 w-full rounded-full bg-slate-100 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all ${confidenceColor(confScore)}`}
              style={{ width: `${Math.round(confScore * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {/* Compact Meta Strip */}
      <div className="mt-5 pt-4 border-t border-slate-200 grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
        <div className="flex items-start gap-2">
          <Target className="w-4 h-4 text-brand-600 mt-0.5 shrink-0" />
          <div>
            <div className="text-slate-500">First Affected</div>
            <div className="font-mono font-semibold text-slate-800">
              {detection.first_affected_component || 'unknown'}
            </div>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Activity className="w-4 h-4 text-accent-500 mt-0.5 shrink-0" />
          <div>
            <div className="text-slate-500">Failure Class</div>
            <div className="font-semibold text-slate-800">
              {detection.failure_class_display_name || formatLabel(detection.failure_class)}
            </div>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Clock className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
          <div>
            <div className="text-slate-500">Execution Time / Loops</div>
            <div className="font-semibold text-slate-800">
              {execution_metadata.execution_time_seconds}s ({execution_metadata.investigation_iterations} iter)
            </div>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Cpu className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
          <div>
            <div className="text-slate-500">Engine / Model</div>
            <div className="font-mono font-semibold text-slate-800 truncate">
              {execution_metadata.model_name}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
