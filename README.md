# Self-Healing Platform — Round 1: Incident Detection, Investigation & Root Cause Diagnosis

## Start here for Round 1

From the project folder with Python 3.11 and an active virtual environment, run

```powershell
python -m pip install -r requirements.txt
python -m backend
```

The command uses the same investigation as the dashboard. It needs no running database or web server.
For an offline demo, set `$env:LLM_PROVIDER="none"` first. This selects local playbook rules.
A configured live provider can receive masked evidence. Use synthetic inputs.

Try `python -m backend tests/test_data/normal/N06_api_rate_limiting.json` for another example.
Read the terminal summary and open the matching JSON under `outputs/local/`. Running the same filename again replaces its report.
The JSON includes the investigation trace. CPU time is measured for the Python process. Model requests include failed attempts.
Token totals include only usage returned by providers.

### Follow one incident

Start at `run` in [orchestrator.py](backend/agents/orchestrator.py). Follow these three calls.

1. [Detect](backend/agents/detection_agent.py) checks whether the alert has evidence behind it. The sample dashboard is 45 minutes behind its 15 minute limit.
2. [Investigate](backend/agents/investigation_agent.py) follows dependencies and compares possible explanations. The earlier ingestion job failed when a required field was missing.
3. [Diagnose](backend/agents/diagnosis_agent.py) explains the likely cause, cites the evidence and lists what is still unknown. A follow-up can check missing sources.

The web dashboard and database setup below are optional for this walkthrough.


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
  - Secret & PII masking (`backend/security.py`) before storage, display, or LLM calls (`S09`).
  - Prompt-injection detection & untrusted-data delimiting (`backend/security.py`) (`S08`).
  - Enforced read-only tool contract (`READ_ONLY = True`) verified by automated tests.
- **PostgreSQL Persistence (Native `JSONB`):** SQLAlchemy 2.x + `psycopg` v3 connecting to PostgreSQL (with transparent in-memory fallback if Postgres is offline during standalone local dev/tests).
- **Modular Optional LLM Support:** Supports Gemini, OpenAI, or Anthropic via environment variables; runs cleanly in transparently labelled deterministic mode (`deterministic-engine-v1`) when no API key is configured.
- **React + JavaScript + Tailwind CSS Dashboard:** Modern AIOps interface (no TypeScript, no chatbot gimmicks) featuring KPI charts, JSON upload/preview, fixture selector, root-cause separation, causal chain, interactive SVG dependency graph, evidence explorer, timeline, trace viewer, and downloadable JSON/Markdown reports.

---

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Pydantic v2, PyYAML, SQLAlchemy 2.x, `psycopg[binary]` v3, HTTPX
- **Database:** PostgreSQL 16 (native `JSONB` storage for incident bundles, diagnoses, traces, and flags)
- **Frontend:** React 18, **JavaScript (`.jsx`/`.js`)**, Vite, Tailwind CSS, Recharts, Lucide Icons
- **Testing:** Pytest + FastAPI `TestClient` (45 tests including all 25 JSON fixtures)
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

## Follow one incident through the backend

Start with [orchestrator.py](backend/agents/orchestrator.py). Search for `def run(`. This function coordinates the three agents.

1. **Detect.** [detection_agent.py](backend/agents/detection_agent.py) decides whether the alert needs investigation. [analysis.py](backend/analysis.py) compares the alert and evidence with the playbooks. A weak match triggers a general investigation.
2. **Investigate.** [investigation_agent.py](backend/agents/investigation_agent.py) reads evidence, traces dependencies and checks possible explanations. The readers live in [tools.py](backend/tools.py).
3. **Diagnose.** [diagnosis_agent.py](backend/agents/diagnosis_agent.py) explains the likely cause and what is still unknown. If more evidence could help, the orchestrator can request another pass. The report and JSON share the same result.

### Try an unfamiliar incident

Paste this example into the dashboard. Change the alert or add logs and compare the evidence and confidence. The ID identifies the record. It never selects an answer.

```json
{
  "incident_id": "demo-reading",
  "alert": {
    "type": "irregular_reading",
    "component": "sensor",
    "message": "Readings have stopped changing"
  }
}
```

[schemas.py](backend/schemas.py) defines the input. Use one alert or a nonempty alerts list. Extra fields are preserved, but the agent can only interpret evidence it knows how to read. [security.py](backend/security.py) masks sensitive text and flags suspicious instructions in evidence.

### Change the rules

- [failure_classes.yaml](config/failure_classes.yaml) lists the clues for each class and the points for matching them. To add a class, add a playbook with a new ID, alert types, general keywords, evidence sources and hypotheses. Keep incident IDs and expected answers out of these rules.
- [severity_rules.yaml](config/severity_rules.yaml) controls how impact affects severity.
- The `investigation` section of `failure_classes.yaml` lists extra sources to check when confidence is low or evidence conflicts.

Restart the backend after changing YAML. To add a dashboard sample, put a JSON file in a category folder under `tests/test_data/` and refresh the page.

## Project Structure

```text
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── config/
│   ├── failure_classes.yaml
│   └── severity_rules.yaml
├── data/
│   ├── incidents/
│   ├── logs/
│   ├── metrics/
│   ├── metadata/
│   └── past_incidents/
├── backend/
│   ├── main.py, routes.py, samples.py
│   ├── agents/ (orchestrator and three agents)
│   ├── analysis.py, validation.py
│   ├── investigation/ (playbooks, evidence, dependencies, hypotheses)
│   ├── tools.py, llm.py, security.py
│   ├── schemas.py, config.py
│   └── db/ (database.py, repository.py)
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
