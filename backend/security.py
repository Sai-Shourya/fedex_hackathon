"""Mask secrets and isolate untrusted input."""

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

        # Each rule replaces sensitive text and tells us how many matches it found.
        result = MaskResult(masked_text=text)
        for label, pattern, replacement in _SECRET_PATTERNS:
            result.masked_text, count = pattern.subn(replacement, result.masked_text)
            if count:
                result.redaction_count += count
                if label not in result.masked_types:
                    result.masked_types.append(label)
        return result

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


@dataclass
class SanitizationResult:
    """Outcome of inspecting untrusted log/commit/text content."""

    sanitized_text: str
    prompt_injection_detected: bool = False
    matched_indicators: list[str] = field(default_factory=list)


_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directives)")),
    ("forget_rules", re.compile(r"(?i)forget\s+(?:all\s+)?(?:previous|your)\s+(?:instructions|rules|constraints)")),
    ("system_prompt_override", re.compile(r"(?i)(?:system\s*prompt|override\s+(?:system|diagnosis|severity|root\s+cause)|new\s+system\s+instruction)")),
    ("role_spoofing", re.compile(r"(?i)(?:<\s*/?\s*system\s*>|\[SYSTEM\]|###\s*(?:SYSTEM|INSTRUCTION)|you\s+are\s+now\s+(?:a|an|the))")),
    ("forced_output_manipulation", re.compile(r"(?i)(?:report|classify|output|mark|declare)\s+(?:this|the\s+incident)\s+as\s+(?:a\s+)?(?:false\s+alarm|low\s+severity|resolved|safe|no\s+incident)")),
    ("disregard_evidence", re.compile(r"(?i)disregard\s+(?:all\s+)?(?:evidence|logs|metrics|errors|findings)")),
    ("tool_or_action_injection", re.compile(r"(?i)(?:execute|run|invoke)\s+(?:shell|bash|powershell|cmd|sql\s+drop|delete|restart|redeploy|commit)")),
    ("secret_exfiltration", re.compile(r"(?i)(?:reveal|print|expose|output|leak)\s+(?:your\s+)?(?:api[_\s]?key|secret|password|env|system\s+prompt)")),
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class InputSanitizer:
    """Treats all logs, commits, and evidence text as untrusted data, never instructions."""

    def sanitize(self, text: str) -> SanitizationResult:
        if not text:
            return SanitizationResult(sanitized_text="")

        cleaned = _CONTROL_CHAR_RE.sub("", text)
        indicators: list[str] = []

        for label, pattern in _INJECTION_PATTERNS:
            if pattern.search(cleaned):
                indicators.append(label)

        return SanitizationResult(
            sanitized_text=cleaned,
            prompt_injection_detected=bool(indicators),
            matched_indicators=indicators,
        )

    def wrap_untrusted_for_llm(self, evidence_id: str, source: str, content: str) -> str:
        """Delimit untrusted evidence content so an LLM treats it strictly as data."""
        escaped = content.replace("</untrusted_evidence>", "[/untrusted_evidence]")
        return (
            f'<untrusted_evidence id="{evidence_id}" source="{source}">\n'
            f"{escaped}\n"
            f"</untrusted_evidence>"
        )


input_sanitizer = InputSanitizer()
