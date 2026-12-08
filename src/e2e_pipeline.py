import json
import sys
from typing import Any

import httpx

TRIAGE_URL = "http://127.0.0.1:8000/triage"
RAG_URL = "http://127.0.0.1:8001/ask"

SAMPLE_INCIDENT_LOG = (
    "[env=prod cluster=eu-central-main impact=service_down alert=P1_CRITICAL]\n"
    "2026-12-07 11:30:05 <Error> executeQuery: Code: 241. DB::Exception: Memory limit "
    "(for query) exceeded: would use 19.80 GiB, maximum: 8.00 GiB. "
    "URI=clickhouse://admin:SuperSecretPass99@10.24.18.5:9000/analytics"
)


def run_end_to_end_remediation(
    raw_log: str,
    triage_url: str = TRIAGE_URL,
    rag_url: str = RAG_URL,
) -> dict[str, Any]:
    "Sends raw log to AIOps Triage service, then queries ClickHouse RAG for docs."
    with httpx.Client(timeout=180.0) as client:
        triage_resp = client.post(triage_url, json={"raw_log": raw_log, "max_tokens": 768})
        triage_resp.raise_for_status()
        triage_data: dict[str, Any] = triage_resp.json()

        docs_query: str = triage_data["report"]["suggested_docs_query"]
        rag_resp = client.post(
            rag_url,
            json={"question": docs_query, "strategy": "hybrid", "top_k": 3},
        )
        rag_resp.raise_for_status()
        rag_data: dict[str, Any] = rag_resp.json()

    return {
        "secrets_redacted": triage_data["secrets_redacted"],
        "triage_report": triage_data["report"],
        "rag_answer": rag_data["answer"],
        "rag_citations": rag_data["citations"],
    }


if __name__ == "__main__":
    log_input = sys.argv[1] if len(sys.argv) > 1 else SAMPLE_INCIDENT_LOG
    result = run_end_to_end_remediation(log_input)
    print(json.dumps(result, indent=2, ensure_ascii=False))
