import React, { useMemo, useState } from 'react';
import { AlertTriangle, GitBranch } from 'lucide-react';

/**
 * Interactive layered SVG Dependency Graph showing upstream/downstream propagation,
 * first affected component highlight, and cycle-detection badges (safe for cyclic graphs).
 */
export default function DependencyGraph({ dependencyAnalysis, firstAffected }) {
  const [selectedNode, setSelectedNode] = useState(null);

  const layout = useMemo(() => {
    const upstream = dependencyAnalysis?.upstream_dependencies || {};
    const downstream = dependencyAnalysis?.downstream_dependencies || {};
    const affectedSet = new Set(dependencyAnalysis?.affected_components || []);
    const propOrder = dependencyAnalysis?.propagation_order || [];
    const nodeNames = Array.from(new Set([...Object.keys(upstream), ...Object.keys(downstream)])).sort();

    // Build edge list strictly from direct parent-child relationships using raw upstream lists?
    // Since upstream/downstream contain reachability, reconstruct clean edges from propagation order or direct adjacency
    const edges = [];
    // Compute layer using minimal upstream count (handles cycles safely!)
    const layers = new Map();
    for (const name of nodeNames) {
      layers.set(name, (upstream[name] || []).length);
    }
    const distinctDepths = Array.from(new Set(layers.values())).sort((a, b) => a - b);
    const depthToCol = new Map(distinctDepths.map((d, i) => [d, i]));

    const cols = new Map();
    const ordered = propOrder.length > 0 ? [...propOrder, ...nodeNames.filter((n) => !propOrder.includes(n))] : nodeNames;
    for (const name of ordered) {
      const col = depthToCol.get(layers.get(name)) ?? 0;
      if (!cols.has(col)) cols.set(col, []);
      cols.get(col).push(name);
    }

    const colWidth = 220;
    const rowHeight = 100;
    const nodeW = 165;
    const nodeH = 54;
    const maxCol = Math.max(1, cols.size);
    const maxRows = Math.max(1, ...Array.from(cols.values()).map((arr) => arr.length));

    const positions = {};
    for (const [colIdx, list] of cols.entries()) {
      const colOffset = ((maxRows - list.length) * rowHeight) / 2;
      list.forEach((name, rowIdx) => {
        positions[name] = {
          x: 40 + colIdx * colWidth,
          y: 45 + colOffset + rowIdx * rowHeight,
          affected: affectedSet.has(name),
          isFirst: name === (firstAffected || dependencyAnalysis?.first_affected_component),
        };
      });
    }

    // Build visual edges between consecutive propagation order nodes that have reachability
    for (const src of nodeNames) {
      const ds = downstream[src] || [];
      for (const tgt of ds) {
        if (src === tgt) continue;
        // Prefer direct-looking step (no intermediate node w where w in downstream[src] and tgt in downstream[w])
        const hasIntermediate = ds.some(
          (mid) => mid !== src && mid !== tgt && (downstream[mid] || []).includes(tgt)
        );
        if (!hasIntermediate) {
          edges.push({ source: src, target: tgt });
        }
      }
    }

    return {
      nodeNames,
      positions,
      edges,
      nodeW,
      nodeH,
      width: Math.max(600, maxCol * colWidth + 60),
      height: Math.max(220, maxRows * rowHeight + 70),
    };
  }, [dependencyAnalysis, firstAffected]);

  const activeNode = selectedNode || firstAffected || dependencyAnalysis?.first_affected_component;
  const activeUp = activeNode ? dependencyAnalysis?.upstream_dependencies?.[activeNode] || [] : [];
  const activeDown = activeNode ? dependencyAnalysis?.downstream_dependencies?.[activeNode] || [] : [];

  return (
    <div className="card p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-brand-600" />
            <h3 className="text-base font-semibold text-slate-900">Dependency & Blast-Radius Graph</h3>
          </div>
          <p className="text-xs text-slate-500">
            Click any component node to inspect its upstream dependencies and downstream impact.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {dependencyAnalysis?.has_cycle && (
            <span className="badge bg-amber-100 text-amber-800 border border-amber-200">
              <AlertTriangle className="w-3 h-3" />
              {dependencyAnalysis.cycles_detected.length} Cycle(s) Detected (Safely Bounded)
            </span>
          )}
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> First Affected
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-400" /> Downstream Affected
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <span className="w-2.5 h-2.5 rounded-full bg-slate-300" /> Unaffected
          </span>
        </div>
      </div>

      {/* SVG Canvas */}
      <div className="rounded-lg border border-slate-200 bg-slate-50 overflow-x-auto">
        {layout.nodeNames.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">No dependency nodes reported.</div>
        ) : (
          <svg
            width={layout.width}
            height={layout.height}
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="min-w-full"
          >
            <defs>
              <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto">
                <polygon points="0 0, 8 3.5, 0 7" fill="#64748b" />
              </marker>
            </defs>

            {layout.edges.map((edge, idx) => {
              const s = layout.positions[edge.source];
              const t = layout.positions[edge.target];
              if (!s || !t) return null;
              const x1 = s.x + layout.nodeW;
              const y1 = s.y + layout.nodeH / 2;
              const x2 = t.x;
              const y2 = t.y + layout.nodeH / 2;
              const isAffectedEdge = s.affected && t.affected;
              const sameCol = Math.abs(s.x - t.x) < 10;
              return (
                <path
                  key={`${edge.source}-${edge.target}-${idx}`}
                  d={
                    sameCol
                      ? `M ${s.x + layout.nodeW / 2} ${s.y + layout.nodeH} C ${s.x + layout.nodeW / 2 + 40} ${
                          (s.y + t.y) / 2 + layout.nodeH / 2
                        }, ${t.x + layout.nodeW / 2 + 40} ${(s.y + t.y) / 2 + layout.nodeH / 2}, ${
                          t.x + layout.nodeW / 2
                        } ${t.y}`
                      : `M ${x1} ${y1} C ${(x1 + x2) / 2} ${y1}, ${(x1 + x2) / 2} ${y2}, ${x2} ${y2}`
                  }
                  fill="none"
                  stroke={isAffectedEdge ? '#f97316' : '#94a3b8'}
                  strokeWidth={isAffectedEdge ? 2.2 : 1.5}
                  markerEnd="url(#arrow)"
                />
              );
            })}

            {layout.nodeNames.map((name) => {
              const pos = layout.positions[name];
              const isSelected = name === activeNode;
              const fill = pos.isFirst ? '#fef2f2' : pos.affected ? '#fff7ed' : '#ffffff';
              const stroke = pos.isFirst ? '#dc2626' : pos.affected ? '#f97316' : '#cbd5e1';
              return (
                <g
                  key={name}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={() => setSelectedNode(name)}
                  className="cursor-pointer"
                >
                  <rect
                    width={layout.nodeW}
                    height={layout.nodeH}
                    rx="10"
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={isSelected ? 2.8 : 1.5}
                  />
                  <text
                    x={layout.nodeW / 2}
                    y={23}
                    textAnchor="middle"
                    className="fill-slate-900 font-mono text-[11px] font-semibold"
                  >
                    {name.length > 20 ? `${name.slice(0, 19)}…` : name}
                  </text>
                  <text
                    x={layout.nodeW / 2}
                    y={40}
                    textAnchor="middle"
                    className={`text-[10px] font-medium ${
                      pos.isFirst ? 'fill-red-600' : pos.affected ? 'fill-orange-600' : 'fill-slate-500'
                    }`}
                  >
                    {pos.isFirst ? 'FIRST AFFECTED' : pos.affected ? 'IMPACTED' : 'HEALTHY / OTHER'}
                  </text>
                </g>
              );
            })}
          </svg>
        )}
      </div>

      {/* Selected Node Details */}
      {activeNode && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
            <div className="font-semibold text-slate-700 mb-1.5">
              Upstream Dependencies of <span className="font-mono">{activeNode}</span> ({activeUp.length})
            </div>
            {activeUp.length === 0 ? (
              <p className="text-slate-500">None (root/source component)</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {activeUp.map((n) => (
                  <span key={n} className="font-mono px-2 py-0.5 rounded bg-white border border-slate-200">
                    {n}
                  </span>
                ))}
              </div>
            )}
          </div>
          <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
            <div className="font-semibold text-slate-700 mb-1.5">
              Downstream Dependents of <span className="font-mono">{activeNode}</span> ({activeDown.length})
            </div>
            {activeDown.length === 0 ? (
              <p className="text-slate-500">None (leaf/consumer component)</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {activeDown.map((n) => (
                  <span key={n} className="font-mono px-2 py-0.5 rounded bg-orange-50 border border-orange-200 text-orange-800">
                    {n}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {dependencyAnalysis?.has_cycle && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
          <strong>Detected Cycle Path(s):</strong>{' '}
          {dependencyAnalysis.cycles_detected.map((cyc) => cyc.join(' → ')).join(' | ')}
        </div>
      )}
    </div>
  );
}
