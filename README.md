# AIOps Incident Triage Engine (QLoRA + MLflow + FastAPI)

[![CI Pipeline](https://github.com)](https://github.com)
[![Hugging Face Model](https://shields.io)](https://huggingface.co)
![Python 3.11+](https://shields.io)
![FastAPI](https://shields.io)
![Code Style: Ruff](https://shields.io)
![Type Checked: Mypy](https://shields.io)

An end-to-end **AIOps Incident Triage microservice** powered by a **4-bit QLoRA fine-tuned `Qwen2.5-3B-Instruct`** model ([`colliiiins/qwen2.5-3b-aiops-triage-lora`](https://huggingface.co)). It sanitizes raw production error logs (redacting credentials, JWTs, DB URIs, and internal IPs), applies smart head-tail token truncation, and generates strictly validated **Pydantic JSON incident reports** (`category`, `severity`, `confidence`, `service_name`, `root_cause`, `remediation_step`, and `suggested_docs_query`).

## System Architecture

```mermaid
flowchart TD
    A[Raw Production Log<br/>ClickHouse / K8s / Docker / Python] --> B[Security & Sanitization Layer<br/>Regex PII & Secret Redaction]
    B --> C[Smart Context Windowing<br/>Head 25% + Tail 75% Token Truncation]
    C --> D[FastAPI Service POST /triage<br/>Async Worker + Temperature 0.0]
    D --> E[QLoRA Fine-Tuned Qwen2.5-3B<br/>Adapter on Hugging Face Hub]
    E --> F[Pydantic v2 Schema Validator<br/>IncidentReport JSON]
    F --> G[Actionable SRE Ticket +<br/>RAG Docs Query]
```

## Key Engineering Highlights

* **Data Security & Smart Truncation (`src/security/masker.py`):**
  * Automatically strips database URIs (`clickhouse://user:pass@host`), JWTs, AWS keys, Bearer tokens, passwords, emails, IPv4 addresses, and user filesystem paths before inference.
  * Implements **Head-Tail Token Truncation (`max_tokens=768`)**, preserving the initial 25% command/startup context and trailing 75% stack trace where root exceptions reside.
* **Zero-Leakage Group-Aware Dataset (`src/data/`):**
  * Generates 1,800 parameterized incident logs across 6 categories (`OOM_MEMORY`, `NETWORK_TIMEOUT`, `AUTH_PERMISSION`, `SYNTAX_CONFIG`, `DATABASE_STORAGE`, `UNKNOWN_CONTEXT`) and splits `train.jsonl` (1,200) vs `golden_eval.jsonl` (600) strictly by `template_id` so evaluation measures generalization to unseen log formats.
* **Completion-Only Loss & MLflow Experimentation (`notebooks/train_qlora_mlflow.ipynb`):**
  * Trains `Qwen/Qwen2.5-3B-Instruct` via 4-bit NF4 QLoRA with **response-only loss masking (`assistant_only_loss=True`)**, computing gradients strictly on target JSON tokens.
  * Tracks hyperparameters, loss curves, and downstream Pydantic schema validity across LoRA ranks (`r=8` vs `r=16`) in **MLflow** and publishes the winning adapter to **Hugging Face Hub**.
* **Production FastAPI & CI/CD (`src/api/`, `.github/workflows/ci.yml`):**
  * Non-blocking async FastAPI service (`/triage`, `/health`) with strict `mypy --strict` typing, `ruff` linting, `pytest` suite, and multi-stage `Dockerfile`.

## Experimental Results (Zero-Leakage Template Split)

All models were evaluated on held-out incident log templates never seen during training (`temperature=0.0`):

| Model / Strategy | Raw JSON Validity | Pydantic Schema Validity | Category Accuracy | Category Macro-F1 | Severity Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| TF-IDF + LogisticRegression | 0.0% | 0.0% | 28.17% | 0.2271 | 20.17% |
| Base `Qwen2.5-3B` (Zero-Shot) | 90.0% | 86.67% | 83.33% | 0.7515 | 10.00% |
| Base `Qwen2.5-3B` (Few-Shot) | 100.0% | 90.00% | 66.67% | 0.5126 | 16.67% |
| QLoRA (`r=16, alpha=32`) | 100.0% | 100.0% | 90.00% | 0.8583 | 15.00% |
| **QLoRA (`r=8, alpha=16`) [Selected]** | **100.0%** | **100.0%** | **93.33%** | **0.9328** | **25.00%** |

**Engineering Takeaways:**
* **Why LLM over Classic ML:** `TF-IDF + LogisticRegression` achieved only `0.2271` Macro-F1 on unseen error templates and cannot synthesize root causes or remediation commands.
* **Why Fine-Tuning over Few-Shot Prompting:** Adding few-shot examples fixed raw JSON formatting (`100%`), but degraded `Category Macro-F1` (`0.7515 -> 0.5126`) due to prompt anchoring bias on a 3B model. QLoRA (`r=8`) achieved **100% Pydantic schema validity** and **0.9328 Macro-F1 (+18.1 pp)**.
* **Rank Selection (`r=8` vs `r=16`):** Lower-rank LoRA (`r=8, alpha=16`) generalized better to unseen templates than `r=16`, which overfit faster to training phrasing.

### Training & Evaluation Evidence (Colab + MLflow)

![MLflow Training & Evaluation Metrics](docs/mlflow_metrics.png)

### Live API Demo (Swagger UI `/triage`)

![Swagger UI Triage Demo](docs/swagger_triage.png)

## Quickstart

```bash
git clone https://github.com
cd aiops-incident-triage

python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run quality checks & unit tests
ruff check src tests
mypy src
pytest

# Start FastAPI server
PYTHONPATH=src uvicorn api.main:app --host 0.0.0.0 --port 8000
```

## API Reference

### `POST /triage`

**Request:**
```json
{
  "raw_log": "2026-12-06 22:15:10 <Error> executeQuery: Code: 241. DB::Exception: Memory limit (for query) exceeded: would use 18.40 GiB. URI=clickhouse://admin:SuperSecret99@10.24.18.5:9000/analytics",
  "max_tokens": 768
}
```

**Response:**
```json
{
  "sanitized_log": "2026-12-06 22:15:10 <Error> executeQuery: Code: 241. DB::Exception: Memory limit (for query) exceeded: would use 18.40 GiB. URI=clickhouse://[REDACTED_USER]:[REDACTED_PASSWORD]@[REDACTED_IP]:9000/analytics",
  "secrets_redacted": true,
  "report": {
    "category": "OOM_MEMORY",
    "severity": "SEV-1",
    "confidence": "high",
    "service_name": "clickhouse-server",
    "root_cause": "Query exceeded max_memory_usage due to high-cardinality aggregation.",
    "remediation_step": "Replace uniqExact with uniqCombined or raise max_memory_usage.",
    "suggested_docs_query": "ClickHouse Code 241 Memory limit for query exceeded"
  },
  "latency_ms": 812.4
}
```
