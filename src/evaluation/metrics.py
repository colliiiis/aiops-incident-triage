import json
from dataclasses import dataclass

from pydantic import ValidationError
from sklearn.metrics import accuracy_score, f1_score

from core.schemas import IncidentReport


@dataclass
class EvalMetrics:
    total_samples: int
    raw_json_validity: float
    schema_validity: float
    category_accuracy: float
    category_macro_f1: float
    severity_accuracy: float
    avg_latency_ms: float


def parse_incident_response(raw_text: str) -> tuple[bool, IncidentReport | None]:
    """Returns (is_raw_valid_json, validated_report_or_none)."""
    stripped = raw_text.strip()
    is_raw_json = False
    try:
        json.loads(stripped)
        is_raw_json = True
    except json.JSONDecodeError:
        is_raw_json = False

    cleaned = stripped
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3:
            cleaned = "\n".join(lines[1:-1]).strip()

    try:
        report = IncidentReport.model_validate_json(cleaned)
        return is_raw_json, report
    except ValidationError:
        return is_raw_json, None


def compute_eval_metrics(
    targets: list[IncidentReport],
    raw_outputs: list[str],
    latencies_ms: list[float],
) -> EvalMetrics:
    n = len(targets)
    if n == 0:
        raise ValueError("Cannot compute metrics on empty batch")

    raw_valid_count = 0
    schema_valid_count = 0
    y_true_cat: list[str] = []
    y_pred_cat: list[str] = []
    y_true_sev: list[str] = []
    y_pred_sev: list[str] = []

    for target, raw in zip(targets, raw_outputs, strict=True):
        raw_ok, parsed = parse_incident_response(raw)
        raw_valid_count += int(raw_ok)
        y_true_cat.append(target.category)
        y_true_sev.append(target.severity)

        if parsed is not None:
            schema_valid_count += 1
            y_pred_cat.append(parsed.category)
            y_pred_sev.append(parsed.severity)
        else:
            y_pred_cat.append("__INVALID__")
            y_pred_sev.append("__INVALID__")

    cat_acc = float(accuracy_score(y_true_cat, y_pred_cat))
    cat_f1 = float(f1_score(y_true_cat, y_pred_cat, average="macro", zero_division=0))
    sev_acc = float(accuracy_score(y_true_sev, y_pred_sev))

    return EvalMetrics(
        total_samples=n,
        raw_json_validity=round(raw_valid_count / n, 4),
        schema_validity=round(schema_valid_count / n, 4),
        category_accuracy=round(cat_acc, 4),
        category_macro_f1=round(cat_f1, 4),
        severity_accuracy=round(sev_acc, 4),
        avg_latency_ms=round(sum(latencies_ms) / n, 1),
    )
