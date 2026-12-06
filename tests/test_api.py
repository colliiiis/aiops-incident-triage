from fastapi.testclient import TestClient

from api.main import create_app
from api.schemas import TriageRequest, TriageResponse
from core.schemas import IncidentReport
from security.masker import prepare_log_for_llm


class DummyTriageEngine:
    def triage(self, request: TriageRequest) -> TriageResponse:
        sanitized = prepare_log_for_llm(request.raw_log, max_tokens=request.max_tokens)
        return TriageResponse(
            sanitized_log=sanitized,
            secrets_redacted="[REDACTED_" in sanitized,
            report=IncidentReport(
                category="OOM_MEMORY",
                severity="SEV-1",
                confidence="high",
                service_name="clickhouse-server",
                root_cause="Query exceeded max_memory_usage limit.",
                remediation_step="Increase max_memory_usage or use uniqCombined.",
                suggested_docs_query="ClickHouse Code 241 Memory limit exceeded",
            ),
            latency_ms=35.0,
        )


def test_triage_endpoint_redacts_secrets_and_returns_valid_report() -> None:
    client = TestClient(create_app(engine=DummyTriageEngine()))

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    payload = {
        "raw_log": (
            "2026-12-06 Code: 241 Memory limit exceeded "
            "clickhouse://admin:SecretPass123@10.20.30.40:9000/prod"
        )
    }
    res = client.post("/triage", json=payload)
    assert res.status_code == 200
    body = res.json()
    assert body["secrets_redacted"] is True
    assert "SecretPass123" not in body["sanitized_log"]
    assert "10.20.30.40" not in body["sanitized_log"]
    assert body["report"]["category"] == "OOM_MEMORY"