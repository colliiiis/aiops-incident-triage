from security.masker import head_tail_truncate, mask_sensitive_data, prepare_log_for_llm


def test_mask_sensitive_data_redacts_secrets_and_pii() -> None:
    raw = (
        "2026-12-04 ERROR Connecting to clickhouse://admin:SuperSecret123@10.24.18.5:9000/prod "
        "for user alice.smith@company.io from /home/alice/app/run.py "
        "with api_key=sk_live_9876543210abcdef and AWS AKIAIOSFODNN7EXAMPLE"
    )
    masked = mask_sensitive_data(raw)

    assert "SuperSecret123" not in masked
    assert "10.24.18.5" not in masked
    assert "alice.smith@company.io" not in masked
    assert "/home/alice/" not in masked
    assert "sk_live_9876543210abcdef" not in masked
    assert "AKIAIOSFODNN7EXAMPLE" not in masked

    assert "clickhouse://[REDACTED_USER]:[REDACTED_PASSWORD]@[REDACTED_IP]:9000/prod" in masked
    assert "[REDACTED_EMAIL]" in masked
    assert "/home/[REDACTED_USER]/app/run.py" in masked
    assert "api_key=[REDACTED_SECRET]" in masked
    assert "[REDACTED_AWS_KEY]" in masked


def test_head_tail_truncate_preserves_header_and_final_exception() -> None:
    header = "START_COMMAND: clickhouse-client --query 'SELECT * FROM events'\n"
    middle = "INFO: processing block 1234567890\n" * 400
    footer = "\nFATAL: Code: 241. Memory limit (for query) exceeded: would use 12.50 GiB"
    long_log = header + middle + footer

    truncated = head_tail_truncate(long_log, max_tokens=120)
    assert "START_COMMAND:" in truncated
    assert "Code: 241. Memory limit (for query) exceeded" in truncated
    assert "TRUNCATED" in truncated


def test_prepare_log_for_llm_combines_masking_and_truncation() -> None:
    log = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaabbbbbccccc.dddddeeeeefffff\n" * 200
    prepared = prepare_log_for_llm(log, max_tokens=100)
    assert "eyJhbGci" not in prepared
    assert "[REDACTED_JWT]" in prepared