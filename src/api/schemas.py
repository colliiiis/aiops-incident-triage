from pydantic import BaseModel, Field

from core.schemas import IncidentReport


class TriageRequest(BaseModel):
    raw_log: str = Field(..., min_length=5, max_length=50000)
    max_tokens: int = Field(default=768, ge=64, le=2048)


class TriageResponse(BaseModel):
    sanitized_log: str
    secrets_redacted: bool
    report: IncidentReport
    latency_ms: float
