# Architecture — Self-Healing Platform (Round 1)

## Overview

The Self-Healing Platform (Round 1) is a strictly **read-only**, evidence-grounded Incident Detection, Investigation, and Root Cause Diagnosis system designed for the **SHAASTRA 2027 FedEx Hackathon**.

It uses a modular multi-agent workflow orchestrated in Python with configuration-driven playbooks (YAML), strict Pydantic v2 contracts, PostgreSQL (`JSONB`) persistence, and a React + JavaScript + Tailwind CSS dashboard.

## End-to-End Agentic Workflow

```mermaid
flowchart TD
    A["Incident JSON Upload / API"] --> B["Pydantic v2 Validation"]
    B --> C["Security Pipeline: Secret Masker + Prompt-Injection Detector"]
    C --> D["Detection Agent"]
    D --> E["Alert Correlation (Related vs Unrelated)"]
    E --> F["Classification (9 Classes + Fallback) & Severity Scoring"]
    F --> G["Investigation Agent (Playbook-Driven)"]
    G --> H["Read-Only Evidence Adapters (11 Sources)"]
    H --> I["Dependency Tracer (Cycle-Safe) & Timeline Builder"]
    I --> J["Hypothesis Engine & Contradiction Detector"]
    J --> K["Diagnosis Agent"]
    K --> L{"More Evidence Needed & Budget Left?"}
    L -- "Yes (max iterations / timeout)" --> G
    L -- "No" --> M["Evidence Grounding Validator"]
    M --> N["Structured Diagnosis JSON + Human-Readable Report"]
    N --> O[("PostgreSQL (JSONB) Storage")]
    N --> P["React + JavaScript AIOps Dashboard"]
```

## Core Separation of Responsibilities

| Layer | Path | Responsibility |
| --- | --- | --- |
| Schemas | `backend/schemas/` | Strict Pydantic v2 input, evidence, hypothesis, trace, and diagnosis contracts |
| Security | `backend/security/` | Secret/PII masking (`secret_masker.py`) and prompt-injection detection (`input_sanitizer.py`) |
| Tools | `backend/tools/` | Strictly read-only adapters (`READ_ONLY = True`) covering all 11 evidence sources |
| Investigation Engine | `backend/investigation/` | Reusable playbook manager, evidence collector, deduplicator, cycle-safe dependency tracer, timeline builder, hypothesis engine |
| Analysis | `backend/analysis/` | Failure-class scoring, severity rules engine, alert correlator, calibrated confidence calculator, post-diagnosis evidence validator |
| Agents | `backend/agents/` | `DetectionAgent`, `InvestigationAgent`, `DiagnosisAgent`, and `IncidentOrchestrator` |
| LLM Adapter | `backend/llm/provider.py` | Optional modular Gemini / OpenAI / Anthropic integration with deterministic fallback |
| Database | `backend/db/` | SQLAlchemy 2.x ORM with native PostgreSQL `JSONB` columns (plus safe in-memory fallback if DB daemon is offline during local tests) |
| API | `backend/api/routes/` | FastAPI REST endpoints for upload, investigation, diagnosis, reports, traces, samples, playbooks, and health |
| Frontend | `frontend/src/` | React + JavaScript (Vite + Tailwind CSS) incident-management dashboard |

## PostgreSQL Schema Design

- `incidents`: Incident metadata, summary detection columns (indexed for dashboard filtering), raw JSONB bundle, and Round 2 hook columns (`remediation_status`, `approval_required`).
- `diagnoses`: Full Round 1 `DiagnosisOutput` stored as PostgreSQL `JSONB`, plus human-readable Markdown report and execution metrics.
- `evidence_records`: Normalized masked evidence rows linked via foreign key to `incidents`.
- `investigation_traces`: Audit trail of every iteration, tool call, loop decision, and hypothesis change.

## Round 2 Extensibility

Round 1 deliberately ends at **validated root cause diagnosis**. Every `DiagnosisOutput` and database row includes `round2_hooks` (`remediation_ready`, `approval_required`, `status: "round_1_diagnosis_only"`). Round 2 remediation planning, human approval gates, and controlled execution agents can plug directly after `IncidentOrchestrator.run()` without rewriting Round 1 detection, investigation, or diagnosis logic.
