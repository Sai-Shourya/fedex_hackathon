"""Run the full investigation locally with python -m backend [incident.json]."""
import json
import sys
from pathlib import Path

from backend.agents.orchestrator import incident_orchestrator
from backend.schemas import IncidentBundle


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/incidents/sample_incident.json")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        # Practice files wrap the incident in "input". Ignore the answer key.
        bundle = IncidentBundle.model_validate(data.get("input", data))
    except (OSError, ValueError, AttributeError):
        sys.exit("Check the path and incident JSON. See data/incidents/sample_incident.json.")

    report = incident_orchestrator.run(bundle)
    print(report.human_readable_report)
    output = Path("outputs/local") / (path.stem + ".json")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() and output.samefile(path):
        sys.exit("Choose a source outside the report directory.")
    output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    print("Full JSON report saved to", output)


if __name__ == "__main__":
    main()
