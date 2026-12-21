"""Generate structured Round 1 diagnosis packages and traces for every fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.agents.orchestrator import IncidentOrchestrator
from backend.schemas.incident_schema import IncidentBundle
from pydantic import ValidationError


FIXTURE_ROOT = ROOT / "tests" / "test_data"
DIAGNOSIS_ROOT = ROOT / "outputs" / "sample_diagnoses"
TRACE_ROOT = ROOT / "outputs" / "traces"


def main() -> None:
    orchestrator = IncidentOrchestrator()
    generated = 0
    for category in ("normal", "special"):
        for fixture_path in sorted((FIXTURE_ROOT / category).glob("*.json")):
            payload = json.loads(fixture_path.read_text(encoding="utf-8"))
            bundle_data = payload.get("input", payload)
            diagnosis_path = DIAGNOSIS_ROOT / f"{fixture_path.stem}_diagnosis.json"
            trace_path = TRACE_ROOT / f"{fixture_path.stem}_trace.json"
            try:
                bundle = IncidentBundle.model_validate(bundle_data)
            except ValidationError as exc:
                errors = [
                    {"field": ".".join(str(part) for part in item["loc"]), "message": item["msg"]}
                    for item in exc.errors()
                ]
                package = {
                    "fixture": fixture_path.name,
                    "status": "rejected_invalid_incident_bundle",
                    "validation_errors": errors,
                    "human_readable_report": (
                        f"# Fixture rejected: {fixture_path.name}\n\n"
                        "The input did not meet the incident bundle schema, so no diagnosis was produced.\n"
                        + "\n".join(f"- {item['field']}: {item['message']}" for item in errors)
                    ),
                }
                diagnosis_path.write_text(json.dumps(package, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                trace_path.write_text(
                    json.dumps([{"stage": "input_validation", "action": "rejected_invalid_incident_bundle", "errors": errors}], indent=2) + "\n",
                    encoding="utf-8",
                )
                generated += 1
                continue

            output = orchestrator.run(bundle)
            diagnosis_path.write_text(
                json.dumps(output.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            trace_path.write_text(
                json.dumps(
                    [step.model_dump(mode="json") for step in output.investigation.trace],
                    ensure_ascii=False,
                    indent=2,
                ) + "\n",
                encoding="utf-8",
            )
            generated += 1
    print(f"Generated {generated} diagnosis packages and traces.")


if __name__ == "__main__":
    main()
