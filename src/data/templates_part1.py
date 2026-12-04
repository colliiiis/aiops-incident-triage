from dataclasses import dataclass

from core.schemas import ConfidenceLevel, IncidentCategory, SeverityLevel


@dataclass(frozen=True)
class LogTemplate:
    template_id: str
    category: IncidentCategory
    severity: SeverityLevel
    confidence: ConfidenceLevel
    service_name: str
    source_stack: str
    raw_pattern: str
    root_cause: str
    remediation_step: str
    suggested_docs_query: str


TEMPLATES_PART_1: list[LogTemplate] = [
    LogTemplate(
        template_id="ch_oom_241",
        category="OOM_MEMORY",
        severity="SEV-1",
        confidence="high",
        service_name="clickhouse-server",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> executeQuery: Code: 241. DB::Exception: Memory limit (for query) "
            "exceeded: would use {mem_gb} GiB (attempt to allocate chunk of 4194304 bytes), "
            "maximum: 8.00 GiB. Query: SELECT uniqExact(user_id) FROM {table} WHERE host='{ip}'"
        ),
        root_cause="Query exceeded max_memory_usage due to high-cardinality exact aggregation.",
        remediation_step="Replace uniqExact with uniqCombined or raise max_memory_usage.",
        suggested_docs_query="ClickHouse Code 241 Memory limit for query exceeded max_memory_usage",
    ),
    LogTemplate(
        template_id="k8s_oom_137",
        category="OOM_MEMORY",
        severity="SEV-1",
        confidence="high",
        service_name="kubernetes-pod",
        source_stack="Kubernetes",
        raw_pattern=(
            "{ts} kubelet: Pod {pod} in namespace prod terminated with exit code 137 "
            "(OOMKilled). Container memory usage reached {mem_gb}GiB limit on node {ip}."
        ),
        root_cause="Container exceeded its Kubernetes cgroup memory limit and was killed by OOM.",
        remediation_step="Increase resources.limits.memory in Deployment manifest and profile heap.",
        suggested_docs_query="Kubernetes OOMKilled exit code 137 memory limits troubleshooting",
    ),
    LogTemplate(
        template_id="py_cuda_oom",
        category="OOM_MEMORY",
        severity="SEV-2",
        confidence="high",
        service_name="inference-worker",
        source_stack="Python",
        raw_pattern=(
            "{ts} Traceback (most recent call last):\n  File '/home/{user}/serve.py', line 84\n"
            "torch.OutOfMemoryError: CUDA out of memory. Tried to allocate {mem_gb} GiB."
        ),
        root_cause="GPU VRAM exhausted during model batch inference.",
        remediation_step="Reduce inference batch_size or enable FP16/4-bit quantization.",
        suggested_docs_query="PyTorch CUDA out of memory reduce batch size quantization",
    ),
    LogTemplate(
        template_id="ch_socket_209",
        category="NETWORK_TIMEOUT",
        severity="SEV-2",
        confidence="high",
        service_name="clickhouse-distributed",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> DistributedInsertQueue: Code: 209. DB::NetException: "
            "Timeout exceeded while reading from socket ({ip}:9000, receive timeout 30000 ms)."
        ),
        root_cause="Remote ClickHouse shard failed to respond within receive_timeout_ms.",
        remediation_step="Check shard health and increase receive_timeout or optimize shard load.",
        suggested_docs_query="ClickHouse Code 209 NetException Timeout exceeded while reading from socket",
    ),
    LogTemplate(
        template_id="k8s_gateway_504",
        category="NETWORK_TIMEOUT",
        severity="SEV-2",
        confidence="high",
        service_name="nginx-ingress",
        source_stack="Kubernetes",
        raw_pattern=(
            "{ts} [error] upstream timed out (110: Connection timed out) while reading response "
            "header from upstream, client: {ip}, upstream: 'http://10.96.14'"
        ),
        root_cause="Backend API worker exceeded Ingress proxy_read_timeout.",
        remediation_step="Scale backend replicas and increase nginx proxy-read-timeout annotation.",
        suggested_docs_query="Nginx ingress 504 upstream timed out proxy_read_timeout",
    ),
    LogTemplate(
        template_id="pg_conn_timeout",
        category="NETWORK_TIMEOUT",
        severity="SEV-1",
        confidence="high",
        service_name="billing-api",
        source_stack="Python",
        raw_pattern=(
            "{ts} psycopg2.OperationalError: connection to server at '{ip}', port 5432 failed: "
            "Connection timed out. URI=postgresql://{user}:{pwd}@{ip}:5432/billing"
        ),
        root_cause="Database host unreachable or firewall blocking TCP port 5432.",
        remediation_step="Verify security group rules, VPC peering, and PostgreSQL availability.",
        suggested_docs_query="PostgreSQL connection timed out port 5432 network troubleshooting",
    ),
]