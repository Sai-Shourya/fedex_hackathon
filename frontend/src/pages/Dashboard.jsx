import React from 'react';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  HelpCircle,
  Plus,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  formatLabel,
  formatTimestamp,
  severityBadgeClass,
  statusBadgeClass,
} from '../utils/formatters.js';

const SEVERITY_COLORS = {
  critical: '#dc2626',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#10b981',
};

export default function Dashboard({ stats, onOpenIncident, onNavigateSubmit }) {
  const sevData = Object.entries(stats?.severity_distribution || {}).map(([name, value]) => ({
    name: formatLabel(name),
    key: name,
    value,
  }));

  const fcData = (stats?.failure_class_distribution || []).map((item) => ({
    name: formatLabel(item.failure_class).replace(/Or /g, '/ '),
    count: item.count,
  }));

  const recent = stats?.recent_incidents || [];

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Incident Intelligence Overview</h1>
          <p className="text-sm text-slate-500">
            SHAASTRA 2027 FedEx Hackathon • Round 1: Read-Only Detection, Investigation & Root Cause Diagnosis
          </p>
        </div>
        <button
          type="button"
          onClick={onNavigateSubmit}
          className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-brand-700 shadow-sm transition w-fit"
        >
          <Plus className="w-4 h-4" />
          Analyze Incident JSON
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium uppercase tracking-wide">
            <span>Total Processed</span>
            <Activity className="w-4 h-4 text-brand-600" />
          </div>
          <div className="text-3xl font-bold text-slate-900 mt-2">{stats?.total_incidents ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1 flex items-center gap-1">
            <Database className="w-3 h-3" />
            Storage: <span className="font-mono">{stats?.storage_mode || 'loading'}</span>
          </div>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium uppercase tracking-wide">
            <span>Confirmed Incidents</span>
            <AlertOctagon className="w-4 h-4 text-red-600" />
          </div>
          <div className="text-3xl font-bold text-red-600 mt-2">{stats?.confirmed_incidents ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">
            Suspected: {stats?.suspected_incidents ?? 0}
          </div>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium uppercase tracking-wide">
            <span>False Alarms</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-3xl font-bold text-emerald-600 mt-2">{stats?.false_alarms ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">Filtered without escalation</div>
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium uppercase tracking-wide">
            <span>Insufficient Info</span>
            <HelpCircle className="w-4 h-4 text-amber-600" />
          </div>
          <div className="text-3xl font-bold text-amber-600 mt-2">{stats?.insufficient_information ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">Honest uncertainty reported</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="card p-6 lg:col-span-2">
          <h2 className="text-base font-semibold text-slate-900 mb-1">Incidents by Failure Class</h2>
          <p className="text-xs text-slate-500 mb-4">Distribution across the 9 supported classes & fallback</p>
          {fcData.length === 0 ? (
            <div className="h-56 flex items-center justify-center rounded-lg border border-dashed border-slate-200 text-sm text-slate-400">
              No diagnosed incidents yet — submit an incident or fixture to populate charts.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={fcData} layout="vertical" margin={{ left: 20, right: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                  <YAxis type="category" dataKey="name" width={160} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#4d148c" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card p-6">
          <h2 className="text-base font-semibold text-slate-900 mb-1">Severity Breakdown</h2>
          <p className="text-xs text-slate-500 mb-4">Critical / High / Medium / Low</p>
          {sevData.every((d) => d.value === 0) ? (
            <div className="h-56 flex items-center justify-center rounded-lg border border-dashed border-slate-200 text-sm text-slate-400">
              No severity data yet.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={48} outerRadius={80} paddingAngle={3}>
                    {sevData.map((entry) => (
                      <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || '#94a3b8'} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="grid grid-cols-2 gap-2 mt-2 text-xs">
            {sevData.map((s) => (
              <div key={s.key} className="flex items-center justify-between px-2 py-1 rounded bg-slate-50">
                <span className="flex items-center gap-1.5 text-slate-600">
                  <span
                    className="w-2.5 h-2.5 rounded-full"
                    style={{ backgroundColor: SEVERITY_COLORS[s.key] }}
                  />
                  {s.name}
                </span>
                <span className="font-mono font-semibold text-slate-800">{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="card p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold text-slate-900">Recent Incidents</h2>
          <span className="text-xs text-slate-500">{recent.length} record(s)</span>
        </div>

        {recent.length === 0 ? (
          <div className="rounded-lg bg-slate-50 border border-dashed border-slate-300 p-8 text-center space-y-3">
            <AlertTriangle className="w-8 h-8 text-slate-400 mx-auto" />
            <p className="text-sm font-medium text-slate-700">No incidents have been processed yet</p>
            <p className="text-xs text-slate-500">
              Load any of the 25 Normal/Special test fixtures or upload your own incident JSON bundle to start.
            </p>
            <button
              type="button"
              onClick={onNavigateSubmit}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand-600 px-4 py-2 text-xs font-medium text-white hover:bg-brand-700"
            >
              Open Incident Input <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-600 uppercase tracking-wide border-b border-slate-200">
                <tr>
                  <th className="py-2.5 px-3">Incident ID</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Failure Class</th>
                  <th className="py-2.5 px-3">First Affected</th>
                  <th className="py-2.5 px-3">Confidence</th>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {recent.map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-50 transition">
                    <td className="py-2.5 px-3 font-mono font-semibold text-brand-700">{inc.incident_id}</td>
                    <td className="py-2.5 px-3">
                      <span className={`badge ${statusBadgeClass(inc.classification_status)}`}>
                        {formatLabel(inc.classification_status || 'pending')}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      {inc.severity ? (
                        <span className={`badge ${severityBadgeClass(inc.severity)}`}>
                          {formatLabel(inc.severity)}
                        </span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-slate-700">{formatLabel(inc.failure_class || 'pending')}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-700">
                      {inc.first_affected_component || inc.alert_component}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-slate-800">
                      {inc.confidence_score != null ? `${Math.round(inc.confidence_score * 100)}%` : '—'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                      {formatTimestamp(inc.timestamp || inc.created_at)}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onOpenIncident(inc.incident_id)}
                        className="inline-flex items-center gap-1 font-medium text-brand-600 hover:text-brand-800"
                      >
                        Inspect <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
