const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

async function request(path, options = {}) {
  const url = `${API_BASE}${path}`;
  const response = await fetch(url, {
    headers: {
      ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }

  if (!response.ok) {
    const err = new Error(
      data?.detail?.error ||
        (typeof data?.detail === 'string' ? data.detail : `Request failed with HTTP ${response.status}`)
    );
    err.status = response.status;
    err.details = data?.detail?.details || data?.detail?.message || data?.detail || null;
    throw err;
  }
  return data;
}

export const api = {
  getHealth: () => request('/api/health'),
  getStats: () => request('/api/incidents/stats/summary'),
  listIncidents: () => request('/api/incidents'),
  getIncidentBundle: (incidentId) => request(`/api/incidents/${encodeURIComponent(incidentId)}`),
  getDiagnosis: (incidentId) => request(`/api/incidents/${encodeURIComponent(incidentId)}/diagnosis`),
  getReport: (incidentId) => request(`/api/incidents/${encodeURIComponent(incidentId)}/report`),
  getTrace: (incidentId) => request(`/api/incidents/${encodeURIComponent(incidentId)}/trace`),
  getEvidence: (incidentId) => request(`/api/incidents/${encodeURIComponent(incidentId)}/evidence`),
  listSamples: () => request('/api/samples'),
  getSample: (category, filename) =>
    request(`/api/samples/${encodeURIComponent(category)}/${encodeURIComponent(filename)}`),
  listPlaybooks: () => request('/api/playbooks'),
  getSeverityRules: () => request('/api/config/severity-rules'),
  uploadIncidentFile: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request('/api/incidents/upload', { method: 'POST', body: formData });
  },
  investigateBundle: (payload) =>
    request('/api/investigate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reinvestigateIncident: (incidentId) =>
    request(`/api/incidents/${encodeURIComponent(incidentId)}/investigate`, {
      method: 'POST',
    }),
};
