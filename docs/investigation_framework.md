# Investigation Framework & Playbook Extension Guide

## One Reusable Engine, Not Nine Separate Apps

The investigation framework uses a single common engine (`InvestigationAgent` + `EvidenceCollector` + `DependencyTracer` + `TimelineBuilder` + `HypothesisEngine`). Domain-specific knowledge lives strictly in `config/failure_classes.yaml`.

### Supported Failure Classes (9 + Fallback)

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

## How to Add a New Failure Class

1. Open `config/failure_classes.yaml`.
2. Append a new entry under `playbooks:` with:
   - `id` (unique snake_case identifier)
   - `display_name`
   - `description`
   - `keywords` (weighted lowercase strings; quote HTTP codes or numeric tokens)
   - `alert_types`
   - `relevant_evidence_sources`
   - `initial_checks`
   - `hypothesis_templates` (each with `id_suffix`, `description`, `evidence_signals`, `expected_sources`, `priority`)
   - `dependency_checks`
3. Restart the backend (or call `playbook_manager.register_playbook(...)` dynamically at runtime).
4. Zero changes to `detection_agent.py`, `investigation_agent.py`, or `diagnosis_agent.py` are required.

## Controlled Investigation Loops

`IncidentOrchestrator` prevents infinite loops using two configurable guardrails in `.env`:
- `MAX_INVESTIGATION_ITERATIONS` (default: `3`)
- `MAX_INVESTIGATION_SECONDS` (default: `30`)

The `investigation` section of `config/failure_classes.yaml` controls follow-up checks. If Iteration 1 ends with low/medium confidence (`< 0.72`) or detects cross-source contradictions, `DiagnosisAgent.suggest_additional_sources()` requests a targeted follow-up pass across secondary read-only sources (e.g., `git_commits`, `configurations`, `past_incidents`, `source_data`). Every loop decision is recorded in `investigation.trace`.

## Evidence Grounding & Honest Uncertainty

- Every evidence item receives a unique `EV-XXX` ID.
- Duplicate records are fingerprinted and skipped (`duplicate_evidence_skipped`).
- Records missing timestamps are preserved in `evidence` and listed under `untimestamped_evidence_ids` — timestamps are **never invented**.
- Cyclic dependency graphs are traversed safely using BFS visited sets and 3-color DFS cycle detection.
- Recent deployments are evaluated for component and technical overlap before being blamed (`S10`).
- Post-diagnosis `EvidenceValidator` verifies that every referenced `EV-XXX` ID exists and that no known secret patterns remain unmasked.
