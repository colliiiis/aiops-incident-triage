from core.schemas import IncidentReport
from evaluation.metrics import compute_eval_metrics, parse_incident_response


def _sample_report(cat: str = "OOM_MEMORY", sev: str = "SEV-1") -> IncidentReport:
    return IncidentReport.model_validate(
        {
            "category": cat,
            "severity": sev,
            "confidence": "high",
            "service_name": "clickhouse-server",
            "root_cause": "Memory limit exceeded during query execution.",
            "remediation_step": "Increase max_memory_usage or optimize query.",
            "suggested_docs_query": "ClickHouse Code 241 memory limit exceeded",
        }
    )


def test_parse_incident_response_handles_raw_and_markdown_json() -> None:
    rep = _sample_report()
    raw_ok, parsed = parse_incident_response(rep.model_dump_json())
    assert raw_ok is True
    assert parsed is not None
    assert parsed.category == "OOM_MEMORY"

    md_wrapped = f"```json\n{rep.model_dump_json()}\n```"
    raw_ok_md, parsed_md = parse_incident_response(md_wrapped)
    assert raw_ok_md is False
    assert parsed_md is not None


def test_compute_eval_metrics_scores_valid_and_invalid_outputs() -> None:
    t1 = _sample_report("OOM_MEMORY", "SEV-1")
    t2 = _sample_report("NETWORK_TIMEOUT", "SEV-2")
    metrics = compute_eval_metrics(
        targets=[t1, t2],
        raw_outputs=[t1.model_dump_json(), "not a json"],
        latencies_ms=[100.0, 200.0],
    )
    assert metrics.raw_json_validity == 0.5
    assert metrics.schema_validity == 0.5
    assert metrics.category_accuracy == 0.5
    assert metrics.avg_latency_ms == 150.0