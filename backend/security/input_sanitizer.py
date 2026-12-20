"""Prompt-injection detection and untrusted data sanitization."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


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
