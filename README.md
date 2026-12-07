# AIOps Incident Triage Engine (QLoRA + MLflow + FastAPI)

End-to-end AIOps microservice powered by `Qwen2.5-3B-Instruct` ([colliiiins/qwen2.5-3b-aiops-triage-lora](https://huggingface.co)). Features PII/secret redaction, context/traceback truncation, and Pydantic v2 JSON validation.

## Architecture & Results
* **QoLR / Qwen2.5-3B** achieves **100% Pydantic Schema Validity** and **96.67% Severity Accuracy**.
* Includes full CI/CD badge, Mermaid architecture flowchart, MLflow metrics (`docs/mlflow_metrics.png`), and Swagger UI demo (`docs/swagger_triage.png`).

## Quickstart
```bash
git clone https://github.com
cd aiops-incident-triage
pip install -r requirements.txt
PYTHONPATH=src uvicorn api.main:app --host 0.0.0.0 --port 8000
```
