import re
import unicodedata

import tiktoken

_ENC = tiktoken.get_encoding("cl100k_base")

_DB_URI_RE = re.compile(
    r"\b((?:clickhouse|postgres|postgresql|mysql|mongodb|redis|amqp)://)" r"([^:@\s]+):([^@\s]+)@",
    re.IGNORECASE,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key)"
    r"(\s*[=:]\s*)([^\s,;\"']+|\"[^\"]*\"|'[^']*')"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_USER_PATH_RE = re.compile(r"(/home/|/Users/|C:\\Users\\)([A-Za-z0-9._-]+)")


def mask_sensitive_data(text: str) -> str:
    "Normalizes Unicode (NFKC) and masks credentials, tokens, URIs, emails, IPs, and paths."
    norm = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b-\u200f\ufeff\x00-\x08\x0b\x0c\x0e-\x1f]", "", norm)
    cleaned = _DB_URI_RE.sub(r"\1[REDACTED_USER]:[REDACTED_PASSWORD]@", text)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _IPV4_RE.sub("[REDACTED_IP]", cleaned)
    cleaned = _USER_PATH_RE.sub(r"\1[REDACTED_USER]", cleaned)
    return cleaned


def head_tail_truncate(text: str, max_tokens: int = 768, head_ratio: float = 0.25) -> str:
    """Keeps the first 25% (context) and last 75% (root traceback) of long logs."""
    if max_tokens < 32:
        raise ValueError("max_tokens must be at least 32")

    tokens = _ENC.encode(text)
    if len(tokens) <= max_tokens:
        return text

    reserve = 12
    budget = max_tokens - reserve
    head_len = max(1, int(budget * head_ratio))
    tail_len = max(1, budget - head_len)
    dropped = len(tokens) - head_len - tail_len

    head_text = _ENC.decode(tokens[:head_len])
    tail_text = _ENC.decode(tokens[-tail_len:])
    return f"{head_text}\n[... TRUNCATED {dropped} TOKENS ...]\n{tail_text}"


def prepare_log_for_llm(raw_log: str, max_tokens: int = 768) -> str:
    """Full sanitization pipeline: PII/secret masking followed by smart head-tail truncation."""
    masked = mask_sensitive_data(raw_log)
    return head_tail_truncate(masked, max_tokens=max_tokens)
