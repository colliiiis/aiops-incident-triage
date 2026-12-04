from data.templates_part1 import TEMPLATES_PART_1, LogTemplate
from data.templates_part2 import TEMPLATES_PART_2

TEMPLATES_PART_3: list[LogTemplate] = [
    LogTemplate(
        template_id="ch_unknown_table_60",
        category="DATABASE_STORAGE",
        severity="SEV-2",
        confidence="high",
        service_name="clickhouse-server",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> TCPHandler: Code: 60. DB::Exception: Table analytics.{table} "
            "doesn't exist. (UNKNOWN_TABLE) URI=clickhouse://{user}:{pwd}@{ip}:9000/analytics"
        ),
        root_cause="Target table does not exist in the specified ClickHouse database.",
        remediation_step="Check SHOW TABLES in analytics DB and run missing DDL migration.",
        suggested_docs_query="ClickHouse Code 60 UNKNOWN_TABLE Table doesn't exist",
    ),
    LogTemplate(
        template_id="ch_keeper_999",
        category="DATABASE_STORAGE",
        severity="SEV-1",
        confidence="high",
        service_name="clickhouse-keeper",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> ReplicatedMergeTreePartCheckThread: Code: 999. Coordination::Exception: "
            "Connection loss while fetching replication queue for /clickhouse/tables/{table}"
        ),
        root_cause="ClickHouse lost session with ClickHouse Keeper / ZooKeeper coordination cluster.",
        remediation_step="Inspect Keeper quorum health and network latency between nodes.",
        suggested_docs_query="ClickHouse Code 999 Coordination Exception Connection loss Keeper",
    ),
    LogTemplate(
        template_id="disk_enospc_28",
        category="DATABASE_STORAGE",
        severity="SEV-1",
        confidence="high",
        service_name="storage-node",
        source_stack="Linux",
        raw_pattern=(
            "{ts} OSError: [Errno 28] No space left on device: '/var/lib/clickhouse/data/{table}/"
            "202612_1_1_0/data.bin' on host {ip}"
        ),
        root_cause="Filesystem hosting database data directory reached 100% disk utilization.",
        remediation_step="Free disk space, drop old partitions via TTL, or expand EBS volume.",
        suggested_docs_query="ClickHouse No space left on device TTL drop partition storage",
    ),
    LogTemplate(
        template_id="unk_truncated_startup",
        category="UNKNOWN_CONTEXT",
        severity="SEV-4",
        confidence="low",
        service_name="unknown-worker",
        source_stack="Generic",
        raw_pattern=(
            "{ts} INFO: Starting worker process PID 4812 on host {ip}\n"
            "{ts} INFO: Loading configuration from /home/{user}/config.yaml\n"
            "[LOG STREAM INTERRUPTED]"
        ),
        root_cause="Log stream was interrupted before any error message or stack trace was emitted.",
        remediation_step="Collect full container stdout/stderr logs or inspect exit status.",
        suggested_docs_query="ClickHouse server logs troubleshooting incomplete output",
    ),
    LogTemplate(
        template_id="unk_heartbeat_noise",
        category="UNKNOWN_CONTEXT",
        severity="SEV-4",
        confidence="low",
        service_name="health-monitor",
        source_stack="Generic",
        raw_pattern=(
            "{ts} DEBUG: heartbeat check ok latency=4ms\n"
            "{ts} DEBUG: active_connections=12\n"
            "{ts} WARN: transient spike observed"
        ),
        root_cause="Only routine debug telemetry is present without actionable failure context.",
        remediation_step="Enable INFO/ERROR log level and capture the full incident window.",
        suggested_docs_query="ClickHouse system.text_log error debugging configuration",
    ),
    LogTemplate(
        template_id="unk_corrupted_hex",
        category="UNKNOWN_CONTEXT",
        severity="SEV-4",
        confidence="low",
        service_name="ingest-buffer",
        source_stack="Generic",
        raw_pattern=(
            "{ts} RAW_DUMP: 0x7f4a9c00 0x00000000 ??? --- partial frame dropped ---"
        ),
        root_cause="Corrupted binary log fragment lacks structured error or service context.",
        remediation_step="Verify log collector encoding (UTF-8) and re-fetch raw journald logs.",
        suggested_docs_query="ClickHouse logging configuration structured JSON logs",
    ),
]

ALL_TEMPLATES: list[LogTemplate] = TEMPLATES_PART_1 + TEMPLATES_PART_2 + TEMPLATES_PART_3