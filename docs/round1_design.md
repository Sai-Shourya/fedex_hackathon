# Round 1 Design Summary

## Purpose and boundary

Round 1 consumes an abnormal signal and produces a diagnosis package that separates the symptom, immediate failure, likely root cause, confidence, and missing evidence. The workflow ends after diagnosis and report generation. It does not propose or apply remediation and does not implement an approval decision workflow. Evidence adapters are read-only; the app may store its own incident and diagnosis records.

## Workflow

1. **Observe and detect.** Validate the incident bundle, collect initial telemetry, correlate alerts by component, dependency, and time, then classify the signal as confirmed, suspected, false alarm, or insufficient information. Severity is scored from environment, alert severity, SLA, metrics, affected components, downstream scope, and business-impact signals.
2. **Investigate.** A YAML playbook selects relevant evidence sources and hypothesis templates. Read-only adapters collect logs, metrics, pipeline runs and metadata, configuration/change history, Git history, source-data indicators, dependencies, and past incidents. Evidence is masked, injection attempts are flagged, duplicates are removed, and evidence receives stable IDs for the run.
3. **Diagnose.** A dependency tracer identifies upstream failures and downstream impact while bounding cycles. A timeline uses only valid source timestamps. Hypotheses are evaluated against retrieved evidence, contradictions and missing sources are retained, and confidence is calculated from the evidence and uncertainty.
4. **Validate and package.** The evidence validator checks cited IDs and known secret patterns. The API returns structured JSON; the Markdown report is rendered from that same output. The dashboard exposes summary, timeline, hypotheses, dependency graph, evidence, and trace details.

## Framework extension

Failure-class behavior lives in `config/failure_classes.yaml`; the common collector, dependency tracer, timeline builder, hypothesis engine, and diagnosis agent remain shared. To add a class, add a playbook entry with its keywords, alert types, relevant sources, initial checks, hypothesis templates, and dependency checks. Unknown signals use the generic fallback playbook. Severity weights are separately configurable in `config/severity_rules.yaml`.

## Guardrails and limits

- Adapters expose read methods only and are checked for `READ_ONLY = True` when the evidence collector starts.
- Logs, commits, source text, and alert text are treated as untrusted data. Prompt-injection indicators are recorded; evidence text is delimited when sent to an optional LLM.
- Known secrets and PII patterns are masked before evidence persistence or LLM calls. Deterministic mode (`LLM_PROVIDER=none`) keeps diagnosis processing local. Configuring an external provider sends the masked prompt to that provider.
- Investigation loops are bounded by iteration and wall-clock limits. Missing timestamps are never invented; weak evidence leads to lower confidence and explicit missing evidence.
- Fixture adapters stand in for live cloud, orchestration, and repository integrations. Results depend on the evidence present in each incident bundle and adapter fixture.

## Reproduction and outputs

The repository records model/mode, prompt version, seed, token usage when provided, tool names, iterations, and execution time in each output. For deterministic reproduction, use the pinned repository configuration and `LLM_PROVIDER=none`; live provider results can vary. Regenerate diagnosis packages and step traces for bundled practice incidents with `python scripts/generate_round1_outputs.py`. Usage totals are per incident in the generated JSON; external provider usage is only available when the provider returns token counts.
