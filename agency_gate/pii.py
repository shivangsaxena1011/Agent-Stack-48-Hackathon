"""
Deterministic PII & sensitive-field scanner for AgencyGate payloads.
Detects sensitive keys and common PII patterns even if an agent omits `contains_pii`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple

SENSITIVE_KEY_TOKENS: Tuple[str, ...] = (
    "aadhaar",
    "ssn",
    "passport",
    "pan",
    "phone",
    "mobile",
    "email",
    "dob",
    "birth",
    "address",
    "patient_name",
    "full_name",
    "symptom",
    "diagnosis",
    "medical",
    "income",
    "bank",
    "account",
    "card",
    "password",
    "secret",
    "token",
)

PII_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?:\+\d{1,3}[\s-]?\(?\d{2,5}\)?[\s-]?\d{3,5}[\s-]?\d{4}|\b\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}\b)")),
    ("aadhaar_like", re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")),
    ("ssn_like", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


def _is_already_redacted(val: str) -> bool:
    upper = val.upper()
    return "REDACTED" in upper or val.startswith("***")


def scan_payload_for_pii(payload: Any, prefix: str = "") -> List[str]:
    """Return a sorted list of field paths in `payload` that appear to contain PII."""
    detected: Set[str] = set()

    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            lower_key = key_str.lower()

            if isinstance(value, (dict, list)):
                detected.update(scan_payload_for_pii(value, path))
            else:
                val_str = "" if value is None else str(value)
                if val_str and not _is_already_redacted(val_str):
                    if any(tok in lower_key for tok in SENSITIVE_KEY_TOKENS):
                        detected.add(path)
                    else:
                        for _, pattern in PII_PATTERNS:
                            if pattern.search(val_str):
                                detected.add(path)
                                break
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            path = f"{prefix}[{idx}]"
            detected.update(scan_payload_for_pii(item, path))
    elif isinstance(payload, str) and payload and not _is_already_redacted(payload):
        for label, pattern in PII_PATTERNS:
            if pattern.search(payload):
                detected.add(prefix or label)
                break

    return sorted(detected)


_SEGMENT_RE = re.compile(r"^([^\[\]]+)(?:\[(\d+)\])?$")


def redact_fields(payload: Dict[str, Any], fields: List[str], marker: str = "REDACTED_BY_USER") -> Dict[str, Any]:
    """Return a deep-copied dict with specified dot/index paths redacted."""
    import copy

    cleaned = copy.deepcopy(payload)
    for field_path in fields:
        parts = field_path.split(".")
        cursor: Any = cleaned
        valid = True
        for part in parts[:-1]:
            m = _SEGMENT_RE.match(part)
            if not m:
                valid = False
                break
            key, idx = m.group(1), m.group(2)
            if isinstance(cursor, dict) and key in cursor:
                cursor = cursor[key]
                if idx is not None:
                    i = int(idx)
                    if isinstance(cursor, list) and 0 <= i < len(cursor):
                        cursor = cursor[i]
                    else:
                        valid = False
                        break
            else:
                valid = False
                break
        if not valid:
            continue

        last_m = _SEGMENT_RE.match(parts[-1])
        if not last_m:
            continue
        last_key, last_idx = last_m.group(1), last_m.group(2)
        if isinstance(cursor, dict) and last_key in cursor:
            if last_idx is None:
                cursor[last_key] = marker
            else:
                i = int(last_idx)
                if isinstance(cursor[last_key], list) and 0 <= i < len(cursor[last_key]):
                    cursor[last_key][i] = marker
    return cleaned
