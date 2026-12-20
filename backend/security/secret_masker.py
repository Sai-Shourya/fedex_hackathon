"""Sensitive data detection and masking before evidence storage, display, or LLM calls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class MaskResult:
    """Result of masking sensitive values in text."""

    masked_text: str
    masked_types: list[str] = field(default_factory=list)
    redaction_count: int = 0


# Ordered patterns from most specific to generic key-value pairs
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
        "[REDACTED_GOOGLE_API_KEY]",
    ),
    (
        "openai_or_sk_key",
        re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "db_url_credentials",
        re.compile(r"(?i)((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:)([^@\s/]+)(@)"),
        r"\1[REDACTED_PASSWORD]\3",
    ),
    (
        "key_value_secret",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|access[_-]?token|auth[_-]?token|password|passwd|pwd|client[_-]?secret|x-api-key)\b"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]+)"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        "email_address",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "credit_card",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "phone_number",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
        "[REDACTED_PHONE]",
    ),
]


class SecretMasker:
    """Masks secrets, credentials, tokens, and PII in untrusted text fields."""

    def mask_text(self, text: str) -> MaskResult:
        if not text:
            return MaskResult(masked_text=text)

        current = text
        masked_types: list[str] = []
        total_redactions = 0

        for label, pattern, replacement in _SECRET_PATTERNS:
            current, count = pattern.subn(replacement, current)
            if count > 0:
                if label not in masked_types:
                    masked_types.append(label)
                total_redactions += count

        return MaskResult(
            masked_text=current,
            masked_types=masked_types,
            redaction_count=total_redactions,
        )

    def has_unmasked_secret(self, text: str) -> bool:
        """Check whether any known secret pattern remains unmasked in text."""
        if not text:
            return False
        for _, pattern, _ in _SECRET_PATTERNS:
            match = pattern.search(text)
            if match and "[REDACTED_" not in match.group(0):
                return True
        return False


secret_masker = SecretMasker()
