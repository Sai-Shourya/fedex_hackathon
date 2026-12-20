import React from 'react';
import { AlertTriangle, Layers, ShieldAlert } from 'lucide-react';
import { formatLabel, severityBadgeClass, statusBadgeClass } from '../utils/formatters.js';

export default function DetectionResults({ detection, onEvidenceClick }) {
  const breakdownEntries = Object.entries(detection.severity_breakdown || {});

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div className="card p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-slate-900">Detection Assessment</h3>
          <span className={`badge ${statusBadgeClass(detection.classification_status)}`}>
            {formatLabel(detection.classification_status)}
          </span>
        </div>

        <dl className="grid grid-cols-2 gap-4 text-sm">
          <div>
            <dt className="text-xs text-slate-500">Is Real Incident?</dt>
            <dd className="font-semibold text-slate-900 mt-0.5">{detection.is_incident ? 'Yes' : 'No'}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Severity</dt>
            <dd className="mt-0.5">
              <span className={`badge ${severityBadgeClass(detection.severity)}`}>
                {formatLabel(detection.severity)} ({detection.severity_score}/100)
              </span>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Failure Class</dt>
            <dd className="font-semibold text-slate-900 mt-0.5">
              {detection.failure_class_display_name || formatLabel(detection.failure_class)}
              <span className="block font-mono text-xs font-normal text-slate-500">
                {detection.failure_class}
              </span>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">First Affected Component</dt>
            <dd className="font-mono font-semibold text-brand-600 mt-0.5">
              {detection.first_affected_component || 'unknown'}
            </dd>
          </div>
        </dl>

        <div className="rounded-lg bg-slate-50 border border-slate-200 p-3.5 text-sm text-slate-700">
          <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1">
            Detection Reasoning
          </div>
          {detection.detection_reasoning}
        </div>

        {detection.supporting_evidence_ids?.length > 0 && (
          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
              Supporting Evidence IDs
            </div>
            <div className="flex flex-wrap gap-1.5">
              {detection.supporting_evidence_ids.map((eid) => (
                <button
                  key={eid}
                  type="button"
                  onClick={() => onEvidenceClick && onEvidenceClick(eid)}
                  className="font-mono text-xs px-2 py-0.5 rounded bg-brand-50 text-brand-700 border border-brand-200 hover:bg-brand-100 transition"
                >
                  {eid}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Right column: Severity breakdown + Alert Groups */}
      <div className="space-y-6">
        <div className="card p-6">
          <div className="flex items-center gap-2 mb-3">
            <ShieldAlert className="w-4 h-4 text-accent-500" />
            <h3 className="text-base font-semibold text-slate-900">Severity Score Breakdown</h3>
          </div>
          {breakdownEntries.length === 0 ? (
            <p className="text-sm text-slate-500">No severity factor breakdown recorded.</p>
          ) : (
            <div className="space-y-2">
              {breakdownEntries.map(([key, val]) => (
                <div
                  key={key}
                  className="flex items-center justify-between text-sm py-1.5 border-b border-slate-100 last:border-0"
                >
                  <span className="text-slate-600">{formatLabel(key)}</span>
                  <span className="font-mono text-xs font-semibold text-slate-800">
                    {typeof val === 'object' && val !== null
                      ? val.points !== undefined
                        ? `+${val.points} pts`
                        : JSON.stringify(val)
                      : String(val)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card p-6">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-brand-600" />
              <h3 className="text-base font-semibold text-slate-900">Alert Correlation Groups</h3>
            </div>
            {detection.multiple_unrelated_alerts_detected && (
              <span className="badge bg-amber-100 text-amber-800 border border-amber-200">
                <AlertTriangle className="w-3 h-3" />
                Unrelated Alerts Kept Separate
              </span>
            )}
          </div>
          <div className="space-y-3">
            {(detection.alert_groups || []).map((grp) => (
              <div key={grp.group_id} className="rounded-lg border border-slate-200 p-3 bg-slate-50/70">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono font-semibold text-slate-800">{grp.group_id}</span>
                  <span className="text-slate-500">
                    {grp.alert_count} alert(s) • primary: <span className="font-mono">{grp.primary_component}</span>
                  </span>
                </div>
                <p className="text-xs text-slate-600 mb-1.5">{grp.correlation_reason}</p>
                <ul className="space-y-0.5 text-xs text-slate-700 list-disc list-inside">
                  {(grp.alert_messages || []).map((m, idx) => (
                    <li key={idx}>{m}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
