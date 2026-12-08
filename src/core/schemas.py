from typing import Literal

from pydantic import BaseModel, Field

IncidentCategory = Literal[
    "OOM_MEMORY",
    "NETWORK_TIMEOUT",
    "AUTH_PERMISSION",
    "SYNTAX_CONFIG",
    "DATABASE_STORAGE",
    "UNKNOWN_CONTEXT",
]

SeverityLevel = Literal["SEV-1", "SEV-2", "SEV-3", "SEV-4"]
ConfidenceLevel = Literal["low", "medium", "high"]


class IncidentReport(BaseModel):
    category: IncidentCategory
    severity: SeverityLevel
    confidence: ConfidenceLevel
    service_name: str = Field(..., min_length=1, max_length=64)
    root_cause: str = Field(..., min_length=10, max_length=400)
    remediation_step: str = Field(..., min_length=10, max_length=400)
    suggested_docs_query: str = Field(..., min_length=3, max_length=150)


class LogDatasetSample(BaseModel):
    sample_id: str
    template_id: str
    source_stack: str
    raw_log: str
    sanitized_log: str
    target: IncidentReport
