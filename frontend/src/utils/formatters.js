export function formatLabel(value) {
  if (!value) return 'Unknown';
  return String(value)
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function severityBadgeClass(severity) {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return 'bg-red-100 text-red-800 border border-red-200';
    case 'high':
      return 'bg-orange-100 text-orange-800 border border-orange-200';
    case 'medium':
      return 'bg-amber-100 text-amber-800 border border-amber-200';
    case 'low':
      return 'bg-emerald-100 text-emerald-800 border border-emerald-200';
    default:
      return 'bg-slate-100 text-slate-700 border border-slate-200';
  }
}

export function statusBadgeClass(status) {
  switch ((status || '').toLowerCase()) {
    case 'confirmed':
      return 'bg-red-50 text-red-700 border border-red-200';
    case 'suspected':
      return 'bg-amber-50 text-amber-700 border border-amber-200';
    case 'false_alarm':
      return 'bg-emerald-50 text-emerald-700 border border-emerald-200';
    case 'insufficient_information':
      return 'bg-slate-100 text-slate-700 border border-slate-300';
    default:
      return 'bg-slate-100 text-slate-600 border border-slate-200';
  }
}

export function hypothesisBadgeClass(status) {
  switch ((status || '').toLowerCase()) {
    case 'supported':
      return 'bg-emerald-100 text-emerald-800 border border-emerald-200';
    case 'rejected':
      return 'bg-rose-100 text-rose-800 border border-rose-200';
    case 'inconclusive':
      return 'bg-amber-100 text-amber-800 border border-amber-200';
    case 'unverified':
      return 'bg-slate-100 text-slate-700 border border-slate-200';
    default:
      return 'bg-slate-100 text-slate-600 border border-slate-200';
  }
}

export function confidenceColor(score) {
  if (score >= 0.75) return 'bg-emerald-500';
  if (score >= 0.45) return 'bg-amber-500';
  return 'bg-rose-500';
}

export function formatTimestamp(ts) {
  if (!ts) return 'No timestamp';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

export function downloadTextFile(filename, content, mimeType = 'application/json') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
