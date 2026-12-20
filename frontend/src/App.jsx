import React, { useCallback, useEffect, useState } from 'react';
import {
  BookOpen,
  Database,
  LayoutDashboard,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import IncidentInput from './components/IncidentInput.jsx';
import Dashboard from './pages/Dashboard.jsx';
import IncidentDetails from './pages/IncidentDetails.jsx';
import PlaybooksPage from './pages/PlaybooksPage.jsx';
import { api } from './services/api.js';

export default function App() {
  const [page, setPage] = useState('dashboard'); // dashboard | submit | details | playbooks
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState(null);
  const [activeDiagnosis, setActiveDiagnosis] = useState(null);
  const [errorBanner, setErrorBanner] = useState('');

  const refreshData = useCallback(async () => {
    try {
      const [h, s] = await Promise.all([api.getHealth(), api.getStats()]);
      setHealth(h);
      setStats(s);
      setErrorBanner('');
    } catch (err) {
      setErrorBanner(`Backend unreachable: ${err.message}. Start FastAPI on port 8000.`);
    }
  }, []);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  const handleOpenIncident = async (incidentId) => {
    try {
      const diag = await api.getDiagnosis(incidentId);
      setActiveDiagnosis(diag);
      setPage('details');
    } catch (err) {
      // If ingested but not yet investigated, run investigation now
      try {
        const diag = await api.reinvestigateIncident(incidentId);
        setActiveDiagnosis(diag);
        setPage('details');
        refreshData();
      } catch (innerErr) {
        setErrorBanner(innerErr.message);
      }
    }
  };

  const handleInvestigationComplete = (diagnosis) => {
    setActiveDiagnosis(diagnosis);
    setPage('details');
    refreshData();
  };

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'submit', label: 'Analyze Incident', icon: UploadCloud },
    { id: 'playbooks', label: 'Playbooks & Rules', icon: BookOpen },
  ];

  const pgConnected = health?.database?.connected;

  return (
    <div className="min-h-screen flex bg-slate-50">
      {/* Sidebar */}
      <aside className="hidden md:flex md:flex-col w-64 bg-slate-900 text-slate-100 shrink-0">
        <div className="px-5 py-5 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-brand-500 to-accent-500 flex items-center justify-center font-bold text-white shadow">
              AI
            </div>
            <div>
              <div className="text-sm font-bold leading-tight">Self-Healing Ops</div>
              <div className="text-[11px] text-slate-400">FedEx SHAASTRA 2027 • R1</div>
            </div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = page === item.id || (page === 'details' && item.id === 'dashboard');
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setPage(item.id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                  active
                    ? 'bg-brand-600 text-white shadow-sm'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* System Status Footer */}
        <div className="p-4 border-t border-slate-800 space-y-2 text-xs">
          <div className="flex items-center justify-between text-slate-300">
            <span className="flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              Read-Only Mode
            </span>
            <span className="text-emerald-400 font-semibold">ENFORCED</span>
          </div>
          <div className="flex items-center justify-between text-slate-300">
            <span className="flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5 text-slate-400" />
              PostgreSQL
            </span>
            <span className={pgConnected ? 'text-emerald-400 font-medium' : 'text-amber-400 font-medium'}>
              {pgConnected ? 'Connected' : 'Fallback'}
            </span>
          </div>
          <div className="text-[11px] text-slate-400 pt-1">
            Engine:{' '}
            <span className="font-mono text-slate-200">{health?.llm?.model_name || 'checking...'}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile Header */}
        <header className="md:hidden bg-slate-900 text-white px-4 py-3 flex items-center justify-between">
          <span className="font-bold text-sm">Self-Healing Ops • R1</span>
          <div className="flex gap-2">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setPage(item.id)}
                className={`text-xs px-2.5 py-1 rounded ${
                  page === item.id ? 'bg-brand-600' : 'bg-slate-800 text-slate-300'
                }`}
              >
                {item.label.split(' ')[0]}
              </button>
            ))}
          </div>
        </header>

        <main className="flex-1 p-5 md:p-8 max-w-7xl w-full mx-auto">
          {errorBanner && (
            <div className="mb-5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
              {errorBanner}
            </div>
          )}

          {page === 'dashboard' && (
            <Dashboard
              stats={stats}
              onOpenIncident={handleOpenIncident}
              onNavigateSubmit={() => setPage('submit')}
            />
          )}
          {page === 'submit' && (
            <IncidentInput onInvestigationComplete={handleInvestigationComplete} />
          )}
          {page === 'details' && (
            <IncidentDetails data={activeDiagnosis} onBack={() => setPage('dashboard')} />
          )}
          {page === 'playbooks' && <PlaybooksPage />}
        </main>
      </div>
    </div>
  );
}
