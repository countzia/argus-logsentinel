from __future__ import annotations

from fastapi.testclient import TestClient

from argus.api import create_app


def test_health_and_rules() -> None:
    client = TestClient(create_app())
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    rules = client.get("/v1/rules")
    assert rules.status_code == 200
    ids = {item["id"] for item in rules.json()["event_rules"]}
    assert "sqli" in ids


def test_analyze_endpoint() -> None:
    client = TestClient(create_app())
    log = (
        "203.0.113.45 - - [24/Aug/2026:10:16:05 +0000] \"GET /products?id=1' OR '1'='1 HTTP/1.1\" "
        '500 892 "-" "sqlmap/1.6"'
    )
    response = client.post("/v1/analyze", json={"log": log, "log_type": "web"})
    assert response.status_code == 200
    payload = response.json()
    rule_ids = {rule for incident in payload["incidents"] for rule in incident["rule_ids"]}
    assert "sqli" in rule_ids
    assert "scanner_ua" in rule_ids


def test_analyze_rejects_empty() -> None:
    client = TestClient(create_app())
    response = client.post("/v1/analyze", json={"log": "   "})
    assert response.status_code == 400
