# API Documentation — Round 1 Incident Intelligence

Base URL: `http://localhost:8000`  
Interactive OpenAPI Docs: `http://localhost:8000/docs`

## Health & Configuration

### `GET /api/health`
Returns service status, read-only enforcement state, live PostgreSQL connectivity, LLM provider/mode, and playbook count.

### `GET /api/playbooks`
Lists all registered failure-class playbooks (9 classes + `unknown_fallback`).

### `GET /api/config/severity-rules`
Returns the active YAML severity scoring rules and thresholds.

## Incidents & Fixtures

### `POST /api/incidents`
Validates and stores an incident bundle JSON payload. Returns HTTP `201` with incident summary, or HTTP `422` with field-level Pydantic validation details.

### `POST /api/incidents/upload`
Accepts `multipart/form-data` with a `.json` file (`file`). Rejects malformed JSON (`400`) and invalid schemas (`422`). Also supports fixture wrapper JSONs containing `{ "input": { ... } }`.

### `GET /api/incidents`
Lists all ingested and diagnosed incidents.

### `GET /api/incidents/{incident_id}`
Retrieves the stored raw incident bundle JSON.

### `GET /api/incidents/stats/summary`
Returns aggregate dashboard KPIs, severity counts, failure-class distribution, recent incidents, and current `storage_mode` (`postgresql` or `in_memory_fallback`).

### `GET /api/samples`
Lists all available Normal (`N01`–`N09`) and Special (`S01`–`S16`) JSON fixtures.

### `GET /api/samples/{category}/{filename}`
Fetches a specific fixture JSON (`category` is `normal` or `special`).

## Investigation & Diagnosis

### `POST /api/investigate`
One-shot endpoint: validates incoming incident JSON, runs **Detection → Investigation → Root Cause Diagnosis → Evidence Validation**, persists results to PostgreSQL, and returns the full Round 1 `DiagnosisOutput`.

### `POST /api/incidents/{incident_id}/investigate`
Runs (or re-runs) the Round 1 investigation workflow on an already uploaded incident.

### `GET /api/incidents/{incident_id}/diagnosis`
Returns the full structured `DiagnosisOutput` JSON.

### `GET /api/incidents/{incident_id}/report`
Returns the human-readable Markdown diagnosis report derived from the exact same `DiagnosisOutput`.

### `GET /api/incidents/{incident_id}/evidence`
Returns all masked, read-only evidence records collected during investigation.

### `GET /api/incidents/{incident_id}/trace`
Returns the complete agent trace (iterations, stages, tools called, reasons, evidence counts, hypothesis changes).
