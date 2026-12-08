import json
import random
from pathlib import Path

from core.prompts import TRIAGE_SYSTEM_PROMPT
from core.schemas import IncidentReport, LogDatasetSample, SeverityLevel
from data.templates_part1 import LogTemplate
from data.templates_part3 import ALL_TEMPLATES
from security.masker import prepare_log_for_llm

USERS = ["alice", "bob", "deploy_bot", "sre_admin", "ch_writer", "analytics_svc"]
TABLES = ["events_local", "user_sessions", "metrics_buffer", "orders_shard", "audit_log"]
PODS = ["rag-api-7d9f8b-xk2p", "worker-ingest-6c4d-99lm", "ch-proxy-5b8f-21qr"]

SEVERITY_CONTEXT: dict[SeverityLevel, list[str]] = {
    "SEV-1": [
        "env=prod cluster=eu-central-main impact=service_down alert=P1_CRITICAL",
        "env=production tier=tier0_core impact=data_plane_unavailable page_oncall=true",
    ],
    "SEV-2": [
        "env=prod cluster=eu-central-main impact=degraded_latency alert=P2_HIGH",
        "env=production tier=tier1_api impact=partial_errors retry_budget_low=true",
    ],
    "SEV-3": [
        "env=staging cluster=stage-01 impact=non_blocking alert=P3_MEDIUM",
        "env=ci-cd pipeline=build-check impact=single_job_failed auto_retry=false",
    ],
    "SEV-4": [
        "env=telemetry stream=unverified impact=none alert=P4_INFO",
        "env=sandbox stream=partial impact=unknown diagnostics_needed=true",
    ],
}


def _render_sample(tpl: LogTemplate, idx: int, rng: random.Random) -> LogDatasetSample:
    user = rng.choice(USERS)
    ip = f"10.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 254)}"
    ts = f"2026-12-{rng.randint(1, 28):02d} {rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:14"
    raw = tpl.raw_pattern.format(
        ts=ts,
        mem_gb=round(rng.uniform(8.2, 64.0), 2),
        table=rng.choice(TABLES),
        pod=rng.choice(PODS),
        ip=ip,
        user=user,
        pwd=f"P@ss_{rng.randint(10000, 99999)}!",
        secret=f"sk_prod_{rng.randint(100000000000, 999999999999)}",
        email=f"{user}@corp-internal.io",
        jwt="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4f",
    )
    sev_tag = rng.choice(SEVERITY_CONTEXT[tpl.severity])
    raw = f"[{sev_tag}]\n{raw}"
    sanitized = prepare_log_for_llm(raw, max_tokens=768)

    target = IncidentReport(
        category=tpl.category,
        severity=tpl.severity,
        confidence=tpl.confidence,
        service_name=tpl.service_name,
        root_cause=tpl.root_cause,
        remediation_step=tpl.remediation_step,
        suggested_docs_query=tpl.suggested_docs_query,
    )
    return LogDatasetSample(
        sample_id=f"{tpl.template_id}_{idx:04d}",
        template_id=tpl.template_id,
        source_stack=tpl.source_stack,
        raw_log=raw,
        sanitized_log=sanitized,
        target=target,
    )


def build_datasets(
    out_dir: Path = Path("data/processed"),
    samples_per_template: int = 100,
    seed: int = 42,
) -> tuple[list[LogDatasetSample], list[LogDatasetSample]]:
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)

    by_category: dict[str, list[LogTemplate]] = {}
    for tpl in ALL_TEMPLATES:
        by_category.setdefault(tpl.category, []).append(tpl)

    train_samples: list[LogDatasetSample] = []
    eval_samples: list[LogDatasetSample] = []

    for _cat, tpls in sorted(by_category.items()):
        eval_tpl = tpls[-1]
        train_tpls = tpls[:-1]

        for tpl in train_tpls:
            for i in range(samples_per_template):
                train_samples.append(_render_sample(tpl, i, rng))

        for i in range(samples_per_template):
            eval_samples.append(_render_sample(eval_tpl, i, rng))

    rng.shuffle(train_samples)
    rng.shuffle(eval_samples)

    (out_dir / "train.jsonl").write_text(
        "\n".join(s.model_dump_json() for s in train_samples) + "\n", encoding="utf-8"
    )
    (out_dir / "golden_eval.jsonl").write_text(
        "\n".join(s.model_dump_json() for s in eval_samples) + "\n", encoding="utf-8"
    )

    chatml_lines: list[str] = []
    for s in train_samples:
        record = {
            "messages": [
                {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
                {"role": "user", "content": s.sanitized_log},
                {"role": "assistant", "content": s.target.model_dump_json()},
            ]
        }
        chatml_lines.append(json.dumps(record, ensure_ascii=False))
    (out_dir / "train_chatml.jsonl").write_text("\n".join(chatml_lines) + "\n", encoding="utf-8")

    return train_samples, eval_samples


if __name__ == "__main__":
    tr, ev = build_datasets()
    print(f"Generated v2 train={len(train_samples := tr)}, golden_eval={len(eval_samples := ev)}.")
