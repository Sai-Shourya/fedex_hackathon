"""FastAPI integration tests covering upload, full workflow, stats, samples, and validation errors."""

from __future__ import annotations

import io
import json

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["read_only_enforced"] is True
    assert data["playbooks_registered"] == 9
    assert data["fallback_playbook_available"] is True
    assert "database" in data


def test_list_playbooks_and_samples() -> None:
    pb_resp = client.get("/api/playbooks")
    assert pb_resp.status_code == 200
    assert pb_resp.json()["count"] >= 10  # 9 classes + unknown_fallback

    samples_resp = client.get("/api/samples")
    assert samples_resp.status_code == 200
    assert samples_resp.json()["count"] >= 25  # 9 normal + 16 special


def test_upload_investigate_and_retrieve_diagnosis() -> None:
    bundle = {
        "incident_id": "API-INT-001",
        "timestamp": "2026-12-20T10:15:00Z",
        "alert": {
            "type": "data_freshness",
            "severity": "high",
            "component": "shipment_analytics",
            "message": "Shipment analytics table has not updated for 45 minutes",
        },
        "platform": {"name": "shipment_data_platform", "environment": "production"},
        "components": [
            {"name": "shipment_ingestion", "type": "pipeline"},
            {"name": "shipment_analytics", "type": "dashboard"},
        ],
        "dependencies": [{"source": "shipment_ingestion", "target": "shipment_analytics"}],
        "logs": [
            {
                "timestamp": "2026-12-20T10:11:00Z",
                "component": "shipment_ingestion",
                "level": "ERROR",
                "message": "Schema validation failed: required field shipment_status missing",
            }
        ],
        "change_history": [
            {"timestamp": "2026-12-20T10:05:00Z", "component": "shipment_source", "change": "Source schema updated"}
        ],
    }

    upload_resp = client.post(
        "/api/incidents/upload",
        files={"file": ("incident.json", io.BytesIO(json.dumps(bundle).encode("utf-8")), "application/json")},
    )
    assert upload_resp.status_code == 201
    assert upload_resp.json()["incident"]["incident_id"] == "API-INT-001"

    inv_resp = client.post("/api/incidents/API-INT-001/investigate")
    assert inv_resp.status_code == 200
    diag = inv_resp.json()
    assert diag["incident_id"] == "API-INT-001"
    assert diag["detection"]["failure_class"] == "schema_or_data_contract"

    get_diag = client.get("/api/incidents/API-INT-001/diagnosis")
    assert get_diag.status_code == 200

    get_rep = client.get("/api/incidents/API-INT-001/report")
    assert get_rep.status_code == 200
    assert "API-INT-001" in get_rep.json()["report"]

    get_trace = client.get("/api/incidents/API-INT-001/trace")
    assert get_trace.status_code == 200
    assert len(get_trace.json()["steps"]) >= 3

    stats = client.get("/api/incidents/stats/summary")
    assert stats.status_code == 200
    assert stats.json()["total_incidents"] >= 1


def test_malformed_json_upload_returns_useful_errors() -> None:
    bad_json = client.post(
        "/api/incidents/upload",
        files={"file": ("bad.json", io.BytesIO(b"{not valid json"), "application/json")},
    )
    assert bad_json.status_code == 400
    assert "Malformed JSON" in bad_json.json()["detail"]["error"]

    bad_schema = client.post(
        "/api/investigate",
        json={"incident_id": "", "alert": {"type": "x", "severity": "nope", "component": ""}},
    )
    assert bad_schema.status_code == 422
    assert "details" in bad_schema.json()["detail"]
