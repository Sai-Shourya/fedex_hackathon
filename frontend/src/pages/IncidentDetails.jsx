import React, { useState } from 'react';
import {
  ArrowLeft,
  Clock,
  FileText,
  GitBranch,
  Lightbulb,
  Search,
  ShieldAlert,
  Target,
} from 'lucide-react';
import DetectionResults from '../components/DetectionResults.jsx';
import DependencyGraph from '../components/DependencyGraph.jsx';
import EvidencePanel from '../components/EvidencePanel.jsx';
import HypothesisPanel from '../components/HypothesisPanel.jsx';
import IncidentSummary from '../components/IncidentSummary.jsx';
import InvestigationTimeline from '../components/InvestigationTimeline.jsx';
import OutputViewer from '../components/OutputViewer.jsx';
import RootCausePanel from '../components/RootCausePanel.jsx';

const TABS = [
  { id: 'diagnosis', label: 'Root Cause', icon: Target },
  { id: 'detection', label: 'Detection', icon: ShieldAlert },
  { id: 'hypotheses', label: 'Hypotheses', icon: Lightbulb },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'dependencies', label: 'Dependencies', icon: GitBranch },
  { id: 'evidence', label: 'Evidence Explorer', icon: Search },
  { id: 'output', label: 'JSON & Report', icon: FileText },
];

export default function IncidentDetails({ data, onBack }) {
  const [activeTab, setActiveTab] = useState('diagnosis');
  const [highlightedEvidenceId, setHighlightedEvidenceId] = useState(null);

  if (!data) return null;

  const handleEvidenceClick = (eid) => {
    setHighlightedEvidenceId(eid);
    setActiveTab('evidence');
  };

  return (
    <div className="space-y-6">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900 transition"
      >
        <ArrowLeft className="w-4 h-4" />
        Back to Dashboard
      </button>

      <IncidentSummary data={data} />

      {/* Section Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-200 pb-2">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                isActive
                  ? 'bg-brand-600 text-white shadow-sm'
                  : 'text-slate-600 hover:bg-slate-200/60 hover:text-slate-900'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
              {tab.id === 'evidence' && (
                <span
                  className={`ml-0.5 px-1.5 py-0.2 rounded-full text-[10px] ${
                    isActive ? 'bg-white/20 text-white' : 'bg-slate-200 text-slate-700'
                  }`}
                >
                  {data.investigation?.evidence?.length || 0}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Active Section Content */}
      {activeTab === 'diagnosis' && (
        <RootCausePanel diagnosis={data.diagnosis} onEvidenceClick={handleEvidenceClick} />
      )}
      {activeTab === 'detection' && (
        <DetectionResults detection={data.detection} onEvidenceClick={handleEvidenceClick} />
      )}
      {activeTab === 'hypotheses' && (
        <HypothesisPanel
          hypotheses={data.investigation?.hypotheses || []}
          contradictions={data.investigation?.contradictions || []}
          onEvidenceClick={handleEvidenceClick}
        />
      )}
      {activeTab === 'timeline' && (
        <InvestigationTimeline
          timeline={data.investigation?.timeline || []}
          untimestampedIds={data.investigation?.untimestamped_evidence_ids || []}
          onEvidenceClick={handleEvidenceClick}
        />
      )}
      {activeTab === 'dependencies' && (
        <DependencyGraph
          dependencyAnalysis={data.investigation?.dependency_analysis}
          firstAffected={data.detection?.first_affected_component}
        />
      )}
      {activeTab === 'evidence' && (
        <EvidencePanel
          evidence={data.investigation?.evidence || []}
          highlightedId={highlightedEvidenceId}
        />
      )}
      {activeTab === 'output' && <OutputViewer data={data} />}

      {/* Round 2 Extension Hook Banner */}
      <div className="rounded-xl border border-dashed border-brand-200 bg-brand-50/40 px-4 py-3 text-xs text-brand-900 flex flex-wrap items-center justify-between gap-2">
        <span>
          <strong>Round 1 Boundary:</strong> Read-only diagnosis complete. Automated remediation and human-in-the-loop
          approval workflows are intentionally deferred to Round 2.
        </span>
        <span className="font-mono text-[11px] bg-white border border-brand-200 px-2 py-0.5 rounded">
          status: {data.round2_hooks?.status || 'round_1_diagnosis_only'}
        </span>
      </div>
    </div>
  );
}
