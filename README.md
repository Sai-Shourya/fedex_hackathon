# Self-Healing Platform — Round 1: Incident Detection, Investigation & Root Cause Diagnosis

**SHAASTRA 2027 – FedEx Hackathon**

A strictly **read-only**, evidence-grounded, multi-agent AI platform that detects incidents, classifies failure domains, evaluates severity, investigates across multiple read-only evidence sources, traces dependencies (safely handling cycles), reconstructs chronological timelines, evaluates hypotheses, and produces validated structured JSON diagnoses alongside human-readable reports and an interactive React dashboard.

> **Scope Notice:** This implementation covers Round 1 (Observe/Detect → Investigate → Diagnose) and ends with a diagnosis package and report. Remediation recommendations and the human approval gate are later-stage scope; `round2_hooks` are status metadata only and do not implement either workflow.

---

## Key Features

- **Real Incident vs False Alarm Detection:** Distinguishes `confirmed`, `suspected`, `false_alarm`, and `insufficient_information` outcomes instead of treating every alert as an outage.
- **Alert Correlation:** Groups related alerts within connected components and time windows (`S06`) while keeping unrelated alerts separate (`S07`).
- **One Reusable Engine for All 9 Failure Classes + Unknown Fallback:** Configuration-driven YAML playbooks in `config/failure_classes.yaml`.
- **Strictly Read-Only Multi-Source Evidence Adapters (11 Sources):** Application logs, error logs, metrics, pipeline metadata, pipeline execution history, configurations, change history, Git commits, source data, dependencies, and past incidents.
- **Cycle-Safe Dependency Tracing & Root-Component Isolation:** Detects directed cycles without infinite loops (`S14`) and shifts diagnosis from the alerted downstream dashboard to the earliest failing upstream component.
- **Strict Evidence Grounding & Honest Uncertainty:** Every claim cites actual retrieved `EV-XXX` IDs, verified post-diagnosis by `EvidenceValidator`. Contradictions (`S04`), missing logs/metrics (`S02`/`S03`), untimestamped records (`S11`), duplicate evidence (`S13`), and competing hypotheses (`S15`) are surfaced transparently.
- **Security Controls Built-In:**
  - Secret & PII masking (`backend/security/secret_masker.py`) before storage, display, or LLM calls (`S09`).
  - Prompt-injection detection & untrusted-data delimiting (`backend/security/input_sanitizer.py`) (`S08`).
  - Enforced read-only tool contract (`READ_ONLY = True`) verified by automated tests.
- **PostgreSQL Persistence (Native `JSONB`):** SQLAlchemy 2.x + `psycopg` v3 connecting to PostgreSQL (with transparent in-memory fallback if Postgres is offline during standalone local dev/tests).
- **Modular Optional LLM Support:** Supports Gemini, OpenAI, or Anthropic via environment variables; runs cleanly in transparently labelled deterministic mode (`deterministic-engine-v1`) when no API key is configured.
- **React + JavaScript + Tailwind CSS Dashboard:** Modern AIOps interface (no TypeScript, no chatbot gimmicks) featuring KPI charts, JSON upload/preview, fixture selector, root-cause separation, causal chain, interactive SVG dependency graph, evidence explorer, timeline, trace viewer, and downloadable JSON/Markdown reports.

---

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Pydantic v2, PyYAML, SQLAlchemy 2.x, `psycopg[binary]` v3, HTTPX
- **Database:** PostgreSQL 16 (native `JSONB` storage for incident bundles, diagnoses, traces, and flags)
- **Frontend:** React 18, **JavaScript (`.jsx`/`.js`)**, Vite, Tailwind CSS, Recharts, Lucide Icons
- **Testing:** Pytest + FastAPI `TestClient` (43 tests including all 25 JSON fixtures)
- **Deployment:** Docker & Docker Compose (PostgreSQL + Backend + Nginx Frontend)

---

## Supported Failure Classes

1. `data_pipeline_failure` — Data pipeline failures
2. `schema_or_data_contract` — Schema or data-contract changes
3. `sql_or_transformation_error` — SQL or transformation errors
4. `gcp_service_degradation` — GCP service degradation or misconfiguration
5. `auth_permissions_connectivity` — Authentication, permissions, and connectivity issues
6. `infra_or_config_change` — Infrastructure or configuration changes
7. `api_rate_limit_dependency` — API failures, rate limits, and dependency issues
8. `data_quality_source_condition` — Data-quality or unexpected source-data conditions
9. `app_or_framework_defect` — Framework or application-code defects
10. `unknown_fallback` — Generic fallback investigation strategy for unfamiliar errors

---

## Project Structure

```text
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── config/
│   ├── settings.yaml
│   ├── failure_classes.yaml
│   └── severity_rules.yaml
├── data/
│   ├── incidents/
│   ├── logs/
│   ├── metrics/
│   ├── metadata/
│   └── past_incidents/
├── backend/
│   ├── main.py
│   ├── api/
│   │   ├── dependencies.py
│   │   └── routes/ (incident_routes.py, investigation_routes.py, diagnosis_routes.py)
│   ├── agents/ (detection_agent.py, investigation_agent.py, diagnosis_agent.py, orchestrator.py)
│   ├── db/ (database.py, models.py, repository.py)
│   ├── investigation/ (playbook_manager.py, evidence_collector.py, dependency_tracer.py, timeline_builder.py, hypothesis_engine.py)
│   ├── tools/ (base_tool.py, log_reader.py, metrics_reader.py, metadata_reader.py, pipeline_reader.py, config_reader.py, git_reader.py, incident_history_reader.py)
│   ├── analysis/ (classification.py, severity.py, confidence.py, correlation.py, evidence_validation.py)
│   ├── llm/ (provider.py)
│   ├── schemas/ (incident_schema.py, evidence_schema.py, diagnosis_schema.py)
│   ├── services/ (incident_service.py, investigation_service.py, diagnosis_service.py)
│   ├── security/ (secret_masker.py, input_sanitizer.py)
│   └── utils/ (logger.py, time_utils.py)
├── frontend/
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── package.json
│   ├── vite.config.js
│   ├── tailwind.config.js
│   └── src/
│       ├── App.jsx
│       ├── services/api.js
│       ├── utils/formatters.js
│       ├── pages/ (Dashboard.jsx, IncidentDetails.jsx, PlaybooksPage.jsx)
│       └── components/ (IncidentInput.jsx, IncidentSummary.jsx, DetectionResults.jsx, InvestigationTimeline.jsx, HypothesisPanel.jsx, DependencyGraph.jsx, EvidencePanel.jsx, RootCausePanel.jsx, OutputViewer.jsx)
├── tests/
│   ├── test_detection.py
│   ├── test_investigation.py
│   ├── test_diagnosis.py
│   ├── test_security.py
│   ├── test_api.py
│   ├── test_fixtures.py
│   └── test_data/
│       ├── normal/   (N01–N09 JSON fixtures)
│       └── special/  (S01–S16 JSON fixtures)
├── outputs/
│   ├── sample_diagnoses/
│   └── traces/
└── docs/
    ├── architecture.md
    ├── investigation_framework.md
    └── api_documentation.md
```

---

## Setup & Running

### 1. Environment Variables

Copy `.env.example` to `.env` and configure values as needed (no API key is required for deterministic mode):

```bash
cp .env.example .env
```

Key variables:
- `DATABASE_URL` — PostgreSQL connection string (`postgresql+psycopg://postgres:postgres@localhost:5432/incident_intelligence`)
- `LLM_PROVIDER` — `none` (default), `gemini`, `openai`, or `anthropic`
- `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` — optional live LLM keys
- `MAX_INVESTIGATION_ITERATIONS` — loop guard (default `3`)
- `MAX_INVESTIGATION_SECONDS` — timeout guard (default `30`)

### 2. One-Command Run with Docker Compose (Recommended — Includes PostgreSQL 16)

```bash
docker compose up --build
```

- Frontend Dashboard: `http://localhost:3000`
- Backend FastAPI Docs: `http://localhost:8000/docs`
- PostgreSQL 16: `localhost:5432`

### 3. Local Development Run

**Backend (Python 3.11+):**
```bash
pip install -r requirements.txt
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```
*(If PostgreSQL is running at `DATABASE_URL`, tables auto-create on startup. If PostgreSQL is offline, `/api/health` reports it clearly and the API operates using a labelled in-memory fallback store.)*

**Frontend (Node 18+):**
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`. Vite proxies `/api` requests directly to `http://localhost:8000`.

---

## Running Automated Tests

```bash
python -m pytest -v
```

Latest verified test run: **43 passed, 0 failed, 0 skipped, 0 warnings** (includes all 9 normal fixtures `N01`–`N09`, all 16 special fixtures `S01`–`S16`, security checks, read-only enforcement, and FastAPI integration tests).

---

## API Endpoints

See [docs/api_documentation.md](docs/api_documentation.md) for full details:

- `GET /api/health` — Service health, PostgreSQL status, LLM mode, read-only flag
- `POST /api/incidents` — Validate & store incident JSON
- `POST /api/incidents/upload` — Upload `.json` incident file
- `POST /api/investigate` — Run full Round 1 workflow and return `DiagnosisOutput`
- `POST /api/incidents/{incident_id}/investigate` — Investigate an already stored incident
- `GET /api/incidents/{incident_id}/diagnosis` — Structured Round 1 diagnosis JSON
- `GET /api/incidents/{incident_id}/report` — Human-readable Markdown report
- `GET /api/incidents/{incident_id}/evidence` — Masked evidence records
- `GET /api/incidents/{incident_id}/trace` — Investigation iterations & tool calls
- `GET /api/incidents/stats/summary` — Dashboard KPIs and distributions
- `GET /api/samples` & `GET /api/samples/{category}/{filename}` — Fixture selector endpoints
- `GET /api/playbooks` & `GET /api/config/severity-rules` — Active YAML configs

---

## Adding a New Failure-Class Playbook

Add a new entry under `playbooks:` in `config/failure_classes.yaml` and restart the backend — no code changes required in the investigation engine. See [docs/investigation_framework.md](docs/investigation_framework.md).

---

## Security Constraints

- **Read-Only Enforcement:** All adapters inherit from `ReadOnlyEvidenceTool` with `READ_ONLY = True` and expose zero write/delete/restart/commit/deploy methods.
- **No Hardcoded Answers:** Classification and hypothesis evaluation use configurable YAML playbooks and evidence signals rather than incident ID or table-name lookup tables.
- **Untrusted Data Handling:** Logs, commits, and metadata are scanned for prompt-injection attempts and wrapped in `<untrusted_evidence>` delimiters before optional LLM calls.
- **Sensitive Data Redaction:** API keys, JWT/Bearer tokens, DB credentials, private keys, emails, phones, cards, and SSNs are masked before storage or display.

---

## Generating Round 1 Deliverables

Generate fresh JSON diagnosis packages and step-by-step traces for every bundled normal and special practice fixture:

```bash
python scripts/generate_round1_outputs.py
```

Packages are written to `outputs/sample_diagnoses/`; traces are written to `outputs/traces/`. The script invokes the same orchestrator used by the API. Evaluation bundles can be added to `tests/test_data/normal/` or `tests/test_data/special/` and included by rerunning the command.

See [docs/round1_design.md](docs/round1_design.md) for the concise design document. Optional live LLM providers send diagnosis prompts to the configured external provider; set `LLM_PROVIDER=none` to keep diagnosis processing local.

## Known Limitations

- Local deterministic mode uses rule/signal-weighted evaluation rather than deep semantic LLM reasoning when no `LLM_PROVIDER` API key is configured.
- In environments where PostgreSQL is not running locally (e.g., without Docker or local service), persistence uses an explicitly labelled in-memory fallback (`storage_mode: "in_memory_fallback"`).
- External cloud monitoring adapters (live GCP Cloud Logging, Airflow API, GitHub API) are abstracted behind read-only fixture adapters in Round 1 so the platform runs cleanly without FedEx production credentials.
