from unittest.mock import MagicMock, patch

from e2e_pipeline import run_end_to_end_remediation


def test_run_end_to_end_remediation() -> None:
    triage_mock_resp = MagicMock()
    triage_mock_resp.json.return_value = {
        "secrets_redacted": True,
        "report": {
            "category": "OOM_MEMORY",
            "severity": "SEV-1",
            "suggested_docs_query": "ClickHouse Code 241 Memory limit",
        },
    }

    rag_mock_resp = MagicMock()
    rag_mock_resp.json.return_value = {
        "answer": "Increase max_memory_usage in ClickHouse config.",
        "citations": [{"doc_id": "operations/settings/settings.md"}],
    }

    with patch("e2e_pipeline.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.side_effect = [triage_mock_resp, rag_mock_resp]

        res = run_end_to_end_remediation("raw error log")

    assert res["secrets_redacted"] is True
    assert res["triage_report"]["category"] == "OOM_MEMORY"
    assert "max_memory_usage" in res["rag_answer"]
    assert len(res["rag_citations"]) == 1