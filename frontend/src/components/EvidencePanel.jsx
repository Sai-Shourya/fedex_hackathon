import React, { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Lock,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { formatTimestamp } from '../utils/formatters.js';

export default function EvidencePanel({ evidence = [], highlightedId = null }) {
  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [expandedId, setExpandedId] = useState(highlightedId);

  const sources = useMemo(
    () => Array.from(new Set(evidence.map((e) => e.source))).sort(),
    [evidence]
  );

  const filtered = useMemo(() => {
    return evidence.filter((ev) => {
      if (sourceFilter !== 'all' && ev.source !== sourceFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          ev.evidence_id.toLowerCase().includes(q) ||
          ev.component.toLowerCase().includes(q) ||
          ev.description.toLowerCase().includes(q) ||
          ev.content.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [evidence, sourceFilter, search]);

  return (
    <div className="card p-6 space-y-4">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-slate-900">Evidence Explorer</h3>
          <p className="text-xs text-slate-500">
            Click any row to inspect full masked content, tool origin, and security flags.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search evidence..."
              className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs focus:border-brand-600 focus:outline-none"
            />
          </div>
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs focus:border-brand-600 focus:outline-none"
          >
            <option value="all">All Sources ({evidence.length})</option>
            {sources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="overflow-x-auto border border-slate-200 rounded-lg">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-slate-600 uppercase tracking-wide border-b border-slate-200">
            <tr>
              <th className="py-2.5 px-3 w-8" />
              <th className="py-2.5 px-3">ID</th>
              <th className="py-2.5 px-3">Source</th>
              <th className="py-2.5 px-3">Component</th>
              <th className="py-2.5 px-3">Timestamp</th>
              <th className="py-2.5 px-3">Description</th>
              <th className="py-2.5 px-3">Flags</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-6 text-center text-slate-500">
                  No matching evidence records.
                </td>
              </tr>
            ) : (
              filtered.map((ev) => {
                const isOpen = expandedId === ev.evidence_id || highlightedId === ev.evidence_id;
                return (
                  <React.Fragment key={ev.evidence_id}>
                    <tr
                      onClick={() => setExpandedId(isOpen ? null : ev.evidence_id)}
                      className={`cursor-pointer hover:bg-slate-50 transition ${
                        highlightedId === ev.evidence_id ? 'bg-brand-50/60' : ''
                      }`}
                    >
                      <td className="py-2.5 px-3 text-slate-400">
                        {isOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                      </td>
                      <td className="py-2.5 px-3 font-mono font-semibold text-brand-700 whitespace-nowrap">
                        {ev.evidence_id}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="badge bg-slate-100 text-slate-700">{ev.source}</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700 whitespace-nowrap">{ev.component}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                        {formatTimestamp(ev.timestamp)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-800 max-w-md truncate">{ev.description}</td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex gap-1">
                          {ev.flags?.includes('prompt_injection_detected') && (
                            <span className="badge bg-red-100 text-red-700 border border-red-200">
                              <ShieldAlert className="w-3 h-3" /> Injection
                            </span>
                          )}
                          {ev.flags?.includes('sensitive_data_masked') && (
                            <span className="badge bg-amber-100 text-amber-800 border border-amber-200">
                              <Lock className="w-3 h-3" /> Masked
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr className="bg-slate-50/80">
                        <td colSpan={7} className="p-4">
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs mb-3">
                            <div>
                              <span className="text-slate-500">Tool Adapter:</span>{' '}
                              <span className="font-mono font-semibold">{ev.tool_name}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Data Origin:</span>{' '}
                              <span className="font-mono font-semibold">{ev.data_origin}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Relevance:</span>{' '}
                              <span className="font-mono font-semibold">{Math.round((ev.relevance || 0) * 100)}%</span>
                            </div>
                          </div>
                          <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-100 whitespace-pre-wrap break-words">
                            {ev.content}
                          </div>
                          {ev.masked_fields?.length > 0 && (
                            <p className="mt-2 text-xs text-amber-800">
                              Masked sensitive types: <span className="font-mono">{ev.masked_fields.join(', ')}</span>
                            </p>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
