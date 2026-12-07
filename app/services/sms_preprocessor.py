"""Shared SMS text normalization and PII screening utilities.

Used identically by dataset preparation, model training, and live inference
so feature representations stay consistent and dataset-specific redaction
tags (such as Presidio tags in IMC25 or HTML-escaped tags in UCI) cannot leak
as spurious features.
"""

from __future__ import annotations

import html
import re

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_UCI_HASH_TAG_RE = re.compile(r"<#>")
_URL_RE = re.compile(r"<URL>|https?://\S+|www\.\S+", re.IGNORECASE)
_EMAIL_RE = re.compile(
    r"<EMAIL_ADDRESS>|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"<IP_ADDRESS>|\b(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)
_PHONE_RE = re.compile(
    r"<PHONE_NUMBER>|(?<!\d)(?:\+?91[- ]?)?[6-9]\d{9}(?!\d)|(?<!\d)\+\d{1,3}[- ]?\d{6,12}(?!\d)",
    re.IGNORECASE,
)
_AADHAAR_RE = re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_NUMBER_TOKEN_RE = re.compile(
    r"<(?:US_BANK_NUMBER|US_SSN|US_DRIVER_LICENSE|UK_NHS|US_ITIN|MEDICAL_LICENSE|DECIMAL)>"
    r"|\b\d{4}[ -]\d{4}[ -]\d{4}\b"
    r"|\b[A-Z]{5}\d{4}[A-Z]\b"
    r"|\b\d{6,}\b",
    re.IGNORECASE,
)
_DATASET_TAG_RE = re.compile(r"<[A-Z][A-Z0-9_]*>|\[[A-Z][A-Z0-9_]*\]")

_RAW_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RAW_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?91[- ]?)?[6-9]\d{9}(?!\d)|(?<!\d)\+\d{1,3}[- ]?\d{6,12}(?!\d)"
)


def screen_and_redact_pii(text: str) -> tuple[str, dict[str, int]]:
    """Redact raw identifiable PII patterns and return (redacted_text, counts)."""
    counts = {"email": 0, "phone": 0, "aadhaar": 0, "pan": 0}

    cleaned, counts["email"] = _RAW_EMAIL_RE.subn("<EMAIL_ADDRESS>", text)
    cleaned, counts["phone"] = _RAW_PHONE_RE.subn("<PHONE_NUMBER>", cleaned)
    cleaned, counts["aadhaar"] = _AADHAAR_RE.subn("<ID_NUMBER>", cleaned)
    cleaned, counts["pan"] = _PAN_RE.subn("<ID_NUMBER>", cleaned)
    return cleaned, counts


def normalize_sms_text(text: str) -> str:
    """Normalize SMS text consistently across training and live inference."""
    if not text:
        return ""

    cleaned = html.unescape(_ZERO_WIDTH_RE.sub("", text))
    cleaned = _UCI_HASH_TAG_RE.sub(" numbertoken ", cleaned)
    cleaned = _URL_RE.sub(" urltoken ", cleaned)
    cleaned = _EMAIL_RE.sub(" emailtoken ", cleaned)
    cleaned = _IP_RE.sub(" iptoken ", cleaned)
    cleaned = _PHONE_RE.sub(" phonetoken ", cleaned)
    cleaned = _NUMBER_TOKEN_RE.sub(" numbertoken ", cleaned)
    cleaned = _DATASET_TAG_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
    return cleaned
