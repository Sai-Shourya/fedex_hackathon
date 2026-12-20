import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FileJson,
  Loader2,
  Play,
  Upload,
} from 'lucide-react';
import { api } from '../services/api.js';

export default function IncidentInput({ onInvestigationComplete }) {
  const [samples, setSamples] = useState([]);
  const [selectedSampleKey, setSelectedSampleKey] = useState('');
  const [jsonText, setJsonText] = useState('');
  const [fileName, setFileName] = useState('');
  const [validationError, setValidationError] = useState(null);
  const [validationDetails, setValidationDetails] = useState([]);
  const [loadingSample, setLoadingSample] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [stageMessage, setStageMessage] = useState('');
  const fileInputRef = useRef(null);

  useEffect(() => {
    api
      .listSamples()
      .then((res) => {
        setSamples(res.samples || []);
      })
      .catch(() => {
        setSamples([]);
      });
  }, []);

  const handleSampleChange = async (e) => {
    const key = e.target.value;
    setSelectedSampleKey(key);
    setValidationError(null);
    setValidationDetails([]);
    if (!key) return;

    const [category, filename] = key.split('/');
    setLoadingSample(true);
    try {
      const data = await api.getSample(category, filename);
      const bundle = data.input && !data.incident_id ? data.input : data;
      setJsonText(JSON.stringify(bundle, null, 2));
      setFileName(filename);
    } catch (err) {
      setValidationError(`Failed to load sample fixture: ${err.message}`);
    } finally {
      setLoadingSample(false);
    }
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setValidationError(null);
    setValidationDetails([]);
    setFileName(file.name);

    try {
      const text = await file.text();
      setJsonText(text);
      // Validate immediately on backend upload endpoint
      const uploadRes = await api.uploadIncidentFile(file);
      if (uploadRes.bundle) {
        setJsonText(JSON.stringify(uploadRes.bundle, null, 2));
      }
      setStageMessage(`Validated & stored ${uploadRes.incident?.incident_id || file.name}`);
    } catch (err) {
      setValidationError(err.message);
      if (Array.isArray(err.details)) {
        setValidationDetails(err.details);
      } else if (typeof err.details === 'string') {
        setValidationDetails([{ field: 'json', message: err.details }]);
      }
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleRunInvestigation = async () => {
    setValidationError(null);
    setValidationDetails([]);
    setStageMessage('');

    if (!jsonText.trim()) {
      setValidationError('Please upload a JSON file, paste JSON, or select a sample fixture.');
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (err) {
      setValidationError(`Malformed JSON syntax: ${err.message}`);
      return;
    }

    setSubmitting(true);
    setStageMessage('Running Detection -> Investigation -> Root Cause Diagnosis...');
    try {
      const diagnosis = await api.investigateBundle(parsed);
      setStageMessage(`Investigation complete for ${diagnosis.incident_id}`);
      if (onInvestigationComplete) {
        onInvestigationComplete(diagnosis);
      }
    } catch (err) {
      setValidationError(err.message);
      if (Array.isArray(err.details)) {
        setValidationDetails(err.details);
      } else if (typeof err.details === 'string') {
        setValidationDetails([{ field: 'schema', message: err.details }]);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const normalSamples = samples.filter((s) => s.category === 'normal');
  const specialSamples = samples.filter((s) => s.category === 'special');

  return (
    <div className="space-y-6">
      <div className="card p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 mb-5">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Submit Incident Bundle</h2>
            <p className="text-sm text-slate-500">
              Upload an incident JSON file or pick any Normal (N01–N09) or Special (S01–S16) test fixture to run the
              read-only Round 1 investigation pipeline.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition"
            >
              <Upload className="w-4 h-4" />
              Upload JSON
            </button>
            <button
              type="button"
              onClick={handleRunInvestigation}
              disabled={submitting || !jsonText.trim()}
              className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-medium text-white hover:bg-brand-700 disabled:opacity-50 disabled:cursor-not-allowed transition"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
              {submitting ? 'Investigating...' : 'Start Investigation'}
            </button>
          </div>
        </div>

        {/* Sample Selector */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
          <div className="md:col-span-2">
            <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
              Sample Incident Fixture Selector ({samples.length} available)
            </label>
            <select
              value={selectedSampleKey}
              onChange={handleSampleChange}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-800 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-100"
            >
              <option value="">-- Select a test fixture (Normal or Special) --</option>
              <optgroup label="Normal Cases (N01–N09)">
                {normalSamples.map((s) => (
                  <option key={`${s.category}/${s.filename}`} value={`${s.category}/${s.filename}`}>
                    {s.test_case_id}: {s.test_case_name}
                  </option>
                ))}
              </optgroup>
              <optgroup label="Special & Edge Cases (S01–S16)">
                {specialSamples.map((s) => (
                  <option key={`${s.category}/${s.filename}`} value={`${s.category}/${s.filename}`}>
                    {s.test_case_id}: {s.test_case_name}
                  </option>
                ))}
              </optgroup>
            </select>
          </div>
          <div className="flex items-end">
            <div className="w-full rounded-lg bg-slate-50 border border-slate-200 px-3 py-2 text-xs text-slate-600 flex items-center gap-2 truncate">
              <FileJson className="w-4 h-4 text-brand-600 shrink-0" />
              <span className="truncate">{loadingSample ? 'Loading fixture...' : fileName || 'No file selected'}</span>
            </div>
          </div>
        </div>

        {/* Validation Error Display */}
        {validationError && (
          <div className="mb-4 rounded-lg border border-red-200 bg-red-50 p-4">
            <div className="flex items-start gap-2.5 text-sm text-red-800 font-medium">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
              <div>
                <p>{validationError}</p>
                {validationDetails.length > 0 && (
                  <ul className="mt-2 space-y-1 text-xs font-normal text-red-700 list-disc list-inside">
                    {validationDetails.map((d, i) => (
                      <li key={i}>
                        <span className="font-mono font-semibold">{d.field || 'error'}</span>: {d.message}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Status Message */}
        {stageMessage && !validationError && (
          <div className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-800 flex items-center gap-2">
            {submitting ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <CheckCircle2 className="w-4 h-4" />
            )}
            <span>{stageMessage}</span>
          </div>
        )}

        {/* Editable JSON Preview */}
        <div>
          <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
            Incident JSON Preview (editable)
          </label>
          <textarea
            value={jsonText}
            onChange={(e) => {
              setJsonText(e.target.value);
              setValidationError(null);
            }}
            spellCheck={false}
            placeholder='{\n  "incident_id": "INC-001",\n  "alert": { ... },\n  "platform": { "name": "...", "environment": "production" }\n}'
            className="w-full h-96 rounded-lg border border-slate-300 bg-slate-950 p-4 font-mono text-xs text-emerald-300 focus:border-brand-600 focus:outline-none focus:ring-2 focus:ring-brand-100"
          />
        </div>
      </div>
    </div>
  );
}
