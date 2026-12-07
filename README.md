# AIOps Incident Triage Engine (QLoRA + MLflow + FastAPI)

[![CI Pipeline](https://github.com)](https://github.com)

**Tech Stack:** `Python 3.11+` · `QLoRA (PEFT)` · `Qwen2.5-3B-Instruct` · `MLflow` · `FastAPI` · `Pydantic v2` · `Docker` · `Hugging Face Hub`

AIOps Incident Triage microservice utilizing a fine-tuned `Qwen2.5-3B-Instruct` model ([`colliiiins/qwen2.5-3b-aiops-triage-lora`](https://huggingface.co)) to sanitize logs and produce structured Pydantic incident reports.

## Key Features & Results

* **Security & Sanitization:** Automatically redacts sensitive data (JWTs, DB URIs, passwords, IPs) and applies smart head-tail token truncation.
* **Experimental Benchmarks:** Achieves `100.0%` Pydantic Schema Validity, `100.0%` Category Accuracy (`1.0000` Macro-F1), and `96.67%` Severity Accuracy using QLoRA (`r=8`).
* **Production API:** Asynchronous FastAPI service supporting Hugging Face PEFT and Ollama backends.

## Quickstart & Usage

Clone the repository and run quality checks:
```bash
git clone https://github.com
cd aiops-incident-triage
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ruff check src tests && mypy src && pytest
PYTHONPATH=src uvicorn api.main:app --host 0.0.0.0 --port 8000
```

Full documentation, architecture diagrams, and JSON payload examples are available in the repository source and project files.