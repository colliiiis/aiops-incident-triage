from data.templates_part1 import LogTemplate

TEMPLATES_PART_2: list[LogTemplate] = [
    LogTemplate(
        template_id="ch_auth_516",
        category="AUTH_PERMISSION",
        severity="SEV-2",
        confidence="high",
        service_name="clickhouse-server",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> TCPHandler: Code: 516. DB::Exception: {user}: Authentication failed: "
            "password is incorrect, or there is no user with such name. Client IP: {ip}"
        ),
        root_cause="Invalid ClickHouse credentials or missing user profile in users.xml.",
        remediation_step="Verify username/password in secret store and check GRANT/CREATE USER.",
        suggested_docs_query="ClickHouse Code 516 Authentication failed password is incorrect",
    ),
    LogTemplate(
        template_id="docker_sock_perm",
        category="AUTH_PERMISSION",
        severity="SEV-3",
        confidence="high",
        service_name="ci-runner",
        source_stack="Docker",
        raw_pattern=(
            "{ts} ERROR: Got permission denied while trying to connect to the Docker daemon "
            "socket at unix:///var/run/docker.sock for user {user} (api_key={secret})"
        ),
        root_cause="CI runner user lacks membership in the docker Unix group.",
        remediation_step="Run 'sudo usermod -aG docker <service_user>' and restart runner.",
        suggested_docs_query="Docker daemon socket permission denied usermod docker group",
    ),
    LogTemplate(
        template_id="jwt_expired_401",
        category="AUTH_PERMISSION",
        severity="SEV-3",
        confidence="high",
        service_name="auth-gateway",
        source_stack="Python",
        raw_pattern=(
            "{ts} WARNING auth.middleware: jwt.exceptions.ExpiredSignatureError: "
            "Signature has expired for subject {email} token=Bearer {jwt}"
        ),
        root_cause="Client submitted an expired JWT access token.",
        remediation_step="Refresh the access token via /auth/refresh or check NTP clock skew.",
        suggested_docs_query="JWT ExpiredSignatureError token refresh clock skew troubleshooting",
    ),
    LogTemplate(
        template_id="ch_syntax_62",
        category="SYNTAX_CONFIG",
        severity="SEV-3",
        confidence="high",
        service_name="clickhouse-client",
        source_stack="ClickHouse",
        raw_pattern=(
            "{ts} <Error> Syntax error: failed at position 48 ('FINAL'): Code: 62. "
            "DB::Exception: Syntax error in query SELECT count() FROM {table} WHERE id=1 FINAL"
        ),
        root_cause="FINAL modifier placed after WHERE clause instead of directly after table name.",
        remediation_step="Move FINAL immediately after the table identifier: FROM tbl FINAL WHERE.",
        suggested_docs_query="ClickHouse Code 62 Syntax error ReplacingMergeTree FINAL placement",
    ),
    LogTemplate(
        template_id="k8s_yaml_parse",
        category="SYNTAX_CONFIG",
        severity="SEV-3",
        confidence="high",
        service_name="argocd-sync",
        source_stack="Kubernetes",
        raw_pattern=(
            "{ts} Error: YAML parse error on deployment.yaml: error converting YAML to JSON: "
            "yaml: line 42: mapping values are not allowed in this context in /home/{user}/repo"
        ),
        root_cause="Invalid indentation or missing colon in Kubernetes YAML manifest.",
        remediation_step="Validate manifest syntax with 'yamllint' or 'kubectl apply --dry-run'.",
        suggested_docs_query="Kubernetes YAML parse error mapping values are not allowed",
    ),
    LogTemplate(
        template_id="env_missing_config",
        category="SYNTAX_CONFIG",
        severity="SEV-2",
        confidence="high",
        service_name="rag-api",
        source_stack="Python",
        raw_pattern=(
            "{ts} pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\n"
            "qdrant_url\n  Input should be a valid URL, input_value='not_a_url' [type=url_parsing]"
        ),
        root_cause="Malformed URL passed via QDRANT_URL environment variable.",
        remediation_step="Fix QDRANT_URL in .env to include valid scheme (e.g. http://qdrant:6333).",
        suggested_docs_query="Pydantic ValidationError URL scheme configuration environment",
    ),
]
