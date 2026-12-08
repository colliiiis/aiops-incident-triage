import json
import time
from dataclasses import asdict
from pathlib import Path

from openai import OpenAI
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score

from core.prompts import TRIAGE_SYSTEM_PROMPT
from core.schemas import LogDatasetSample
from evaluation.metrics import compute_eval_metrics

FEW_SHOT_EXAMPLES = (
    "\n\nExample 1 Input:\n"
    "2026-12-01 10:12:14 <Error> executeQuery: Code: 241. DB::Exception: "
    "Memory limit (for query) exceeded: would use 12.40 GiB\n"
    "Example 1 Output:\n"
    '{"category":"OOM_MEMORY","severity":"SEV-1","confidence":"high",'
    '"service_name":"clickhouse-server",'
    '"root_cause":"Query exceeded max_memory_usage limit.",'
    '"remediation_step":"Optimize query or raise max_memory_usage.",'
    '"suggested_docs_query":"ClickHouse Code 241 Memory limit exceeded"}\n'
    "Example 2 Input:\n"
    "2026-12-01 10:15:00 INFO: Starting worker process\n[LOG STREAM INTERRUPTED]\n"
    "Example 2 Output:\n"
    '{"category":"UNKNOWN_CONTEXT","severity":"SEV-4","confidence":"low",'
    '"service_name":"unknown-worker",'
    '"root_cause":"Log stream interrupted before any failure message.",'
    '"remediation_step":"Collect full stdout/stderr logs.",'
    '"suggested_docs_query":"ClickHouse server logs troubleshooting"}'
)


def _load_jsonl(path: Path) -> list[LogDatasetSample]:
    with path.open(encoding="utf-8") as f:
        return [LogDatasetSample.model_validate_json(line) for line in f]


def eval_tfidf_baseline(
    train: list[LogDatasetSample], golden: list[LogDatasetSample]
) -> dict[str, float | int | str]:
    vec = TfidfVectorizer(ngram_range=(1, 2), max_features=5000)
    x_train = vec.fit_transform([s.sanitized_log for s in train])
    x_eval = vec.transform([s.sanitized_log for s in golden])

    clf_cat = LogisticRegression(max_iter=1000)
    clf_cat.fit(x_train, [s.target.category for s in train])

    clf_sev = LogisticRegression(max_iter=1000)
    clf_sev.fit(x_train, [s.target.severity for s in train])

    t0 = time.perf_counter()
    pred_cat = clf_cat.predict(x_eval)
    pred_sev = clf_sev.predict(x_eval)
    elapsed_ms = ((time.perf_counter() - t0) * 1000.0) / len(golden)

    y_cat = [s.target.category for s in golden]
    y_sev = [s.target.severity for s in golden]

    return {
        "model": "TF-IDF + LogisticRegression",
        "total_samples": len(golden),
        "raw_json_validity": 0.0,
        "schema_validity": 0.0,
        "category_accuracy": round(float(accuracy_score(y_cat, pred_cat)), 4),
        "category_macro_f1": round(float(f1_score(y_cat, pred_cat, average="macro")), 4),
        "severity_accuracy": round(float(accuracy_score(y_sev, pred_sev)), 4),
        "avg_latency_ms": round(elapsed_ms, 2),
    }


def _stratified_subset(samples: list[LogDatasetSample], per_cat: int = 5) -> list[LogDatasetSample]:
    buckets: dict[str, list[LogDatasetSample]] = {}
    for s in samples:
        if len(buckets.setdefault(s.target.category, [])) < per_cat:
            buckets[s.target.category].append(s)
    subset: list[LogDatasetSample] = []
    for items in buckets.values():
        subset.extend(items)
    return subset


def eval_llm_baseline(
    client: OpenAI,
    model_name: str,
    samples: list[LogDatasetSample],
    system_prompt: str,
    label: str,
) -> dict[str, float | int | str]:
    raw_outputs: list[str] = []
    latencies: list[float] = []

    for idx, s in enumerate(samples, start=1):
        t0 = time.perf_counter()
        resp = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": s.sanitized_log},
            ],
            temperature=0.0,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        content = resp.choices[0].message.content or ""
        raw_outputs.append(content)
        latencies.append(lat_ms)
        if idx % 10 == 0:
            print(f"[{label}] Processed {idx}/{len(samples)}...")

    metrics = compute_eval_metrics([s.target for s in samples], raw_outputs, latencies)
    return {"model": label, **asdict(metrics)}


def main() -> None:
    train = _load_jsonl(Path("data/processed/train.jsonl"))
    golden = _load_jsonl(Path("data/processed/golden_eval.jsonl"))
    subset = _stratified_subset(golden, per_cat=5)

    client = OpenAI(api_key="ollama", base_url="http://localhost:11434/v1")
    model_name = "qwen2.5:3b"

    results = [
        eval_tfidf_baseline(train, golden),
        eval_llm_baseline(
            client, model_name, subset, TRIAGE_SYSTEM_PROMPT, "Base Qwen2.5-3B (Zero-Shot)"
        ),
        eval_llm_baseline(
            client,
            model_name,
            subset,
            TRIAGE_SYSTEM_PROMPT + FEW_SHOT_EXAMPLES,
            "Base Qwen2.5-3B (Few-Shot)",
        ),
    ]

    out_path = Path("data/processed/baseline_metrics.json")
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\n=== Baseline Evaluation Results ===")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
