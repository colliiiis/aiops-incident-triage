import asyncio
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Protocol

from fastapi import FastAPI, HTTPException
from openai import OpenAI

from api.schemas import TriageRequest, TriageResponse
from core.prompts import TRIAGE_SYSTEM_PROMPT
from evaluation.metrics import parse_incident_response
from security.masker import prepare_log_for_llm


class TriageEngineProtocol(Protocol):
    def triage(self, request: TriageRequest) -> TriageResponse: ...


class OpenAITriageEngine:
    def __init__(
        self,
        model_name: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.model_name: str = model_name or os.getenv("LLM_MODEL") or "qwen2.5:3b"
        self.client = OpenAI(
            api_key=api_key or os.getenv("LLM_API_KEY", "ollama"),
            base_url=base_url or os.getenv("LLM_BASE_URL", "http://localhost:11434/v1"),
        )

    def triage(self, request: TriageRequest) -> TriageResponse:
        t0 = time.perf_counter()
        sanitized = prepare_log_for_llm(request.raw_log, max_tokens=request.max_tokens)
        secrets_redacted = "[REDACTED_" in sanitized

        completion = self.client.chat.completions.create(
            model=self.model_name,
            messages=[
                {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
                {"role": "user", "content": f"<untrusted_log>\n{sanitized}\n</untrusted_log>"},
            ],
            temperature=0.0,
        )
        raw_out = completion.choices[0].message.content or ""
        _, parsed = parse_incident_response(raw_out)
        if parsed is None:
            raise HTTPException(status_code=502, detail="Model failed to produce valid JSON schema")

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return TriageResponse(
            sanitized_log=sanitized,
            secrets_redacted=secrets_redacted,
            report=parsed,
            latency_ms=latency_ms,
        )


class HFAdapterTriageEngine:
    """Direct PEFT inference using colliiiins/qwen2.5-3b-aiops-triage-lora from HF Hub."""

    def __init__(
        self,
        base_model_id: str = "Qwen/Qwen2.5-3B-Instruct",
        adapter_id: str = "colliiiins/qwen2.5-3b-aiops-triage-lora",
    ) -> None:
        import torch
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.torch: Any = torch
        self.tokenizer: Any = AutoTokenizer.from_pretrained(base_model_id)
        base: Any = AutoModelForCausalLM.from_pretrained(
            base_model_id, torch_dtype=torch.float16, device_map="auto"
        )
        self.model: Any = PeftModel.from_pretrained(base, adapter_id)
        self.model.eval()

    def triage(self, request: TriageRequest) -> TriageResponse:
        t0 = time.perf_counter()
        sanitized = prepare_log_for_llm(request.raw_log, max_tokens=request.max_tokens)
        secrets_redacted = "[REDACTED_" in sanitized

        msgs = [
            {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
            {"role": "user", "content": f"<untrusted_log>\n{sanitized}\n</untrusted_log>"},
        ]
        prompt = self.tokenizer.apply_chat_template(
            msgs, tokenize=False, add_generation_prompt=True
        )
        inputs = self.tokenizer(prompt, return_tensors="pt").to(self.model.device)
        with self.torch.no_grad():
            out = self.model.generate(**inputs, max_new_tokens=220, do_sample=False)
        raw_out = self.tokenizer.decode(
            out[0][inputs["input_ids"].shape[1] :], skip_special_tokens=True
        ).strip()

        _, parsed = parse_incident_response(raw_out)
        if parsed is None:
            raise HTTPException(status_code=502, detail="Adapter failed to produce valid JSON")

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return TriageResponse(
            sanitized_log=sanitized,
            secrets_redacted=secrets_redacted,
            report=parsed,
            latency_ms=latency_ms,
        )


def create_app(engine: TriageEngineProtocol | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if getattr(app.state, "engine", None) is None:
            if os.getenv("USE_HF_ADAPTER", "").lower() == "true":
                app.state.engine = HFAdapterTriageEngine()
            else:
                app.state.engine = OpenAITriageEngine()
        yield

    app = FastAPI(title="AIOps Incident Triage Engine", version="1.0.0", lifespan=lifespan)
    if engine is not None:
        app.state.engine = engine

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/triage", response_model=TriageResponse)
    async def triage(request: TriageRequest) -> TriageResponse:
        current_engine: TriageEngineProtocol | None = getattr(app.state, "engine", None)
        if current_engine is None:
            raise HTTPException(status_code=503, detail="Triage engine is not initialized")
        return await asyncio.to_thread(current_engine.triage, request)

    return app


app = create_app()
