# AIOps Incident Triage Engine (QLoRA + MLflow + FastAPI)

[![CI Pipeline](https://github.com/colliiiis/aiops-incident-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/colliiiis/aiops-incident-triage/actions/workflows/ci.yml)
[![Hugging Face Model](https://img.shields.io/badge/HuggingFace-Model-yellow.svg)](https://huggingface.co/colliiiins/qwen2.5-3b-aiops-triage-lora)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)
![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)
![Type Checked: Mypy](https://img.shields.io/badge/type%20checked-mypy_strict-blue.svg)

**Tech Stack:** Python 3.11+ · QLoRA (PEFT) · Qwen2.5-3B-Instruct · MLflow · FastAPI · Pydantic v2 · Docker · Hugging Face Hub

An end-to-end **AIOps Incident Triage microservice** powered by a **4-bit QLoRA fine-tuned Qwen2.5-3B-Instruct** model ([colliiiins/qwen2.5-3b-aiops-triage-lora](https://huggingface.co/colliiiins/qwen2.5-3b-aiops-triage-lora)). It sanitizes raw production error logs (redacting credentials, JWTs, DB URIs, and internal IPs), applies smart head-tail token truncation, and generates strictly validated **Pydantic JSON incident reports** (category, severity, confidence, service_name, root_cause, remediation_step, and suggested_docs_query).

## System Architecture

```mermaid
flowchart TD
    A[Raw Log<br/>ClickHouse / K8s] --> B[PII & Secret<br/>Redaction]
    B --> C[Head-Tail<br/>Truncation 768t]
    C --> D[FastAPI /triage<br/>Temp = 0.0]
    D --> E[QLoRA Qwen2.5-3B<br/>HF / Ollama]
    E --> F[Pydantic v2<br/>JSON Validator]
    F --> G[SRE Ticket +<br/>RAG Docs Query]
```

## Key Engineering Highlights

* **Data Security & Smart Truncation (`src/security/masker.py`):**
  * Automatically strips database URIs (`clickhouse://user:pass@host`), JWTs, AWS keys, Bearer tokens, passwords, emails, IPv4 addresses, and user filesystem paths before inference.
  * Implements **Head-Tail Token Truncation (`max_tokens=768`)**, preserving the initial 25% command/startup context and trailing 75% stack trace where root exceptions reside.
* **Zero-Leakage Group-Aware Dataset (`src/data/`):**
  * Generates 1,800 parameterized incident logs with explicit SLA blast-radius context (`env=prod`, `P1_CRITICAL`..`P4_INFO`) across 6 categories (`OOM_MEMORY`, `NETWORK_TIMEOUT`, `AUTH_PERMISSION`, `SYNTAX_CONFIG`, `DATABASE_STORAGE`, `UNKNOWN_CONTEXT`) and splits `train.jsonl` (1,200) vs `golden_eval.jsonl` (600) strictly by `template_id`.
* **Completion-Only Loss & MLflow Experimentation (`notebooks/train_qlora_mlflow.ipynb`):**
  * Trains `Qwen/Qwen2.5-3B-Instruct` via 4-bit NF4 QLoRA with **response-only loss masking (`assistant_only_loss=True`)**, computing gradients strictly on target JSON tokens.
  * Tracks hyperparameters, loss curves, and downstream Pydantic schema validity across LoRA ranks (`r=8` vs `r=16`) in **MLflow** and publishes the winning adapter to **Hugging Face Hub**.
* **Dual-Backend Production FastAPI & CI/CD (`src/api/`, `.github/workflows/ci.yml`):**
  * Non-blocking async FastAPI service (`/triage`, `/health`) supporting both direct Hugging Face PEFT adapter inference (`USE_HF_ADAPTER=true`) and OpenAI-compatible/Ollama endpoints, backed by `mypy --strict`, `ruff`, `pytest`, and Docker.
## Experimental Results (Zero-Leakage Template Split)

All models were evaluated on held-out incident log templates never seen during training (`temperature=0.0`):

| Model / Strategy | Raw JSON Validity | Pydantic Schema Validity | Category Accuracy | Category Macro-F1 | Severity Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| TF-IDF + LogisticRegression | 0.0% | 0.0% | 33.17% | 0.2762 | 83.33% |
| Base `Qwen2.5-3B` (Zero-Shot) | 96.67% | 96.67% | 96.67% | 0.8413 | 36.67% |
| Base `Qwen2.5-3B` (Few-Shot) | 100.0% | 100.0% | 100.0% | 1.0000 | 43.33% |
| **QLoRA (`r=8, alpha=16`) [Selected]** | **100.0%** | **100.0%** | **100.0%** | **1.0000** | **96.67%** |

**Engineering Takeaways:**
* **Why LLM over Classic ML:** `TF-IDF + LogisticRegression` achieved only `0.2762` Category Macro-F1 on unseen error templates and cannot synthesize root causes or remediation commands.
* **Data-Centric SLA Iteration (`25.0% -> 96.67%` Severity Accuracy):** Incorporating explicit blast-radius and environment signals (`env=prod`, `P1_CRITICAL`..`P4_INFO`) enabled the QLoRA adapter to learn internal incident triage SLAs, jumping from `36.67%` (Zero-Shot) and `43.33%` (Few-Shot) to **`96.67%` Severity Accuracy** while maintaining **100% Pydantic schema validity**.
* **Rank Selection (`r=8` vs `r=16`):** In initial ablations, lower-rank LoRA (`r=8, alpha=16`) generalized better to unseen templates than `r=16`, avoiding rapid overfitting on structured templates.

### Training & Evaluation Evidence (Colab + MLflow)

![MLflow Training & Evaluation Metrics](docs/mlflow_metrics.png)

### Live API Demo (Swagger UI `/triage`)

![Swagger UI Triage Demo](docs/swagger_triage.png)

## Limitations & Future Roadmap

* **Synthetic Template Ceiling:** The current 1,800-sample corpus is generated from 18 parameterized infrastructure templates. Next step: fine-tune and evaluate on unstructured real-world logs from **LogHub** (HDFS, Spark, OpenSSH) and anonymized Sentry traces.
* **Cold-Start & CPU Inference Latency:** Loading `Qwen2.5-3B` + PEFT weights (`USE_HF_ADAPTER=true`) requires ~6 GB VRAM/RAM on startup and ~15s/query on CPU. For low-latency production deployment, export the merged model to **4-bit GGUF (`Q4_K_M`)** served via `llama.cpp` / Ollama or **vLLM** on GPU.

## Quickstart

```bash
git clone https://github.com/colliiiis/aiops-incident-triage.git

cd aiops-incident-triage

python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run quality checks & unit tests
ruff check src tests
mypy src
pytest

# Start FastAPI server (Ollama / OpenAI-compatible backend)
PYTHONPATH=src uvicorn api.main:app --host 0.0.0.0 --port 8000

# Or load the fine-tuned Hugging Face adapter directly (requires GPU / torch+peft):
# USE_HF_ADAPTER=true PYTHONPATH=src uvicorn api.main:app --host 0.0.0.0 --port 8000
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

---

## Repository Structure

```text
aiops-incident-triage/
├── .github/workflows/ci.yml        # Automated Ruff, Mypy --strict & Pytest CI
├── docs/                           # MLflow metrics & Swagger UI screenshots
├── notebooks/
│   └── train_qlora_mlflow.ipynb    # 4-bit QLoRA training, MLflow & HF Hub upload
├── src/
│   ├── api/                        # FastAPI app (/triage, /health) & dual-backend engines
│   ├── core/                       # Single-source-of-truth Pydantic schemas & prompts
│   ├── data/                       # 18 incident templates & zero-leakage dataset builder
│   ├── evaluation/                 # Strict JSON/schema validator & baseline runner
│   └── security/                   # Regex PII/secret redactor & head-tail truncator
├── tests/                          # Unit and API integration tests
├── .env.example                    # Environment configuration template
├── Dockerfile                      # Production container image
├── LICENSE                         # Apache 2.0 License
├── pyproject.toml                  # Ruff, Mypy (strict) & Pytest settings
└── requirements.txt                # Core runtime & dev dependencies
```

## Configuration

| Variable | Description | Default |
| :--- | :--- | :--- |
| USE_HF_ADAPTER | Load fine-tuned PEFT adapter directly from Hugging Face Hub (true/false) | false |
| LLM_API_KEY | API key for OpenAI-compatible inference server | ollama |
| LLM_BASE_URL | Endpoint URL for OpenAI-compatible / Ollama server | http://localhost:11434/v1 |
| LLM_MODEL | Model name used when USE_HF_ADAPTER=false | qwen2.5:3b |

> **Note on Direct PEFT Inference:** Running with USE_HF_ADAPTER=true requires GPU packages (torch, transformers, peft, accelerate) installed in your environment.


## Ecosystem Integration (End-to-End SRE Pipeline)

This service integrates directly with [rag-eval-engine](https://github.com/colliiiis/rag-eval-engine) via the generated suggested_docs_query field:

1. **Incident Triage (:8000):** Redacts secrets from raw logs and extracts root cause + suggested_docs_query.
2. **Knowledge Retrieval (:8001):** Automatically queries the ClickHouse Hybrid RAG service for verified documentation and citations.

```bash
# Terminal 1: Start AIOps Triage API on port 8000
PYTHONPATH=src uvicorn api.main:app --port 8000

# Terminal 2: Start ClickHouse RAG API on port 8001 (in rag-eval-engine)
PYTHONPATH=src uvicorn api.main:app --port 8001

# Terminal 3: Run end-to-end automated triage + documentation lookup
PYTHONPATH=src python src/e2e_pipeline.py
# Windows PowerShell: $env:PYTHONPATH="src"; python src\e2e_pipeline.py
```

## Security & Threat Model

This service is hardened against adversarial LLM and infrastructure attack vectors (see [SECURITY.md](SECURITY.md)):

| Attack Vector | Mitigation Control | Module |
| :--- | :--- | :--- |
| Credential & PII Leakage | Regex redaction of DB URIs, JWTs, AWS keys, Bearer tokens, emails, IPs, and user paths prior to LLM inference | src/security/masker.py |
| Unicode Homoglyph Secret Bypass | NFKC normalization and zero-width character stripping before regex secret scanning | src/security/masker.py |
| Log-to-Agent Prompt Injection | Untrusted logs isolated inside <untrusted_log> XML tags with explicit system-level command refusal rules | src/core/prompts.py |
| Context Window DoS | Head-tail token truncation (25% context + 75% traceback, max_tokens=768) & payload cap (50KB) | src/security/masker.py |

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.
