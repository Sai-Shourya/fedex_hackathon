"""Evidence collector coordinating read-only tools, masking, sanitization, and deduplication."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from backend.config import format_utc_iso, parse_timestamp
from backend.schemas import EvidenceRecord, IncidentBundle, TimelineEvent
from backend.security import input_sanitizer, secret_masker
from backend.tools import (
    ConfigReaderTool,
    GitReaderTool,
    IncidentHistoryReaderTool,
    LogReaderTool,
    MetadataReaderTool,
    MetricsReaderTool,
    PipelineReaderTool,
    ReadOnlyEvidenceTool,
)


ALL_EXPECTED_SOURCES: tuple[str, ...] = (
    "application_logs",
    "error_logs",
    "metrics",
    "pipeline_metadata",
    "pipeline_execution_history",
    "configuration",
    "change_history",
    "git_commits",
    "source_data",
    "dependencies",
    "past_incidents",
)


@dataclass
class CollectionResult:
    evidence: list[EvidenceRecord] = field(default_factory=list)
    tools_called: list[str] = field(default_factory=list)
    duplicate_skipped: int = 0
    prompt_injections_flagged: int = 0
    secrets_masked_count: int = 0
    missing_sources: list[str] = field(default_factory=list)


class EvidenceCollector:
    """Collects, masks, sanitizes, and deduplicates evidence using strictly read-only tools."""

    def __init__(self, tools: list[ReadOnlyEvidenceTool] | None = None) -> None:
        self.tools: list[ReadOnlyEvidenceTool] = tools or [
            LogReaderTool(),
            MetricsReaderTool(),
            PipelineReaderTool(),
            ConfigReaderTool(),
            GitReaderTool(),
            MetadataReaderTool(),
            IncidentHistoryReaderTool(),
        ]
        # Enforce read-only contract at construction time
        for tool in self.tools:
            if not getattr(tool, "READ_ONLY", False):
                raise ValueError(f"Tool '{tool.tool_name}' violates Round 1 read-only enforcement.")

    def collect(
        self,
        bundle: IncidentBundle,
        requested_sources: list[str] | None = None,
        existing_evidence: list[EvidenceRecord] | None = None,
        include_local_fixtures: bool = True,
    ) -> CollectionResult:
        """Query read-only tools covering `requested_sources` (or all if None)."""
        result = CollectionResult()
        existing = list(existing_evidence or [])
        seen_hashes: set[str] = {self._fingerprint(ev.source, ev.component, ev.timestamp, ev.content) for ev in existing}
        next_idx = len(existing) + 1
        target_sources = set(requested_sources) if requested_sources else set(ALL_EXPECTED_SOURCES)

        collected_new: list[EvidenceRecord] = []

        # The incoming alert is the observed signal and must be cited separately from telemetry.
        alert = bundle.primary_alert()
        masked_alert = secret_masker.mask_text(alert.message)
        sanitized_alert = input_sanitizer.sanitize(masked_alert.masked_text)
        alert_flags = ["input_signal"]
        if sanitized_alert.prompt_injection_detected:
            alert_flags.append("prompt_injection_detected")
            result.prompt_injections_flagged += 1
        if masked_alert.masked_types:
            alert_flags.append("sensitive_data_masked")
            result.secrets_masked_count += max(1, masked_alert.redaction_count)
        alert_fp = self._fingerprint("alert_signal", alert.component or "unknown", alert.timestamp, sanitized_alert.sanitized_text)
        if alert_fp not in seen_hashes:
            collected_new.append(EvidenceRecord(
                evidence_id=f"EV-{next_idx:03d}", source="alert_signal",
                component=alert.component or "unknown", timestamp=alert.timestamp,
                description=sanitized_alert.sanitized_text, content=sanitized_alert.sanitized_text,
                relevance=1.0, data_origin="incident_bundle", tool_name="alert_ingestion",
                masked_fields=masked_alert.masked_types, flags=alert_flags,
                metadata={"alert_type": alert.type, "severity": alert.severity},
            ))
            seen_hashes.add(alert_fp)
            next_idx += 1

        for tool in self.tools:
            if not (set(tool.supported_sources) & target_sources):
                continue
            result.tools_called.append(tool.tool_name)
            raw_items = tool.fetch(bundle, include_local_fixtures=include_local_fixtures)

            for raw in raw_items:
                if requested_sources and raw.source not in target_sources:
                    continue

                # 1. Mask sensitive information FIRST before storing or exposing
                masked_desc = secret_masker.mask_text(raw.description)
                masked_content = secret_masker.mask_text(raw.content)
                masked_types = sorted(set(masked_desc.masked_types + masked_content.masked_types))
                redactions = masked_desc.redaction_count + masked_content.redaction_count

                # 2. Sanitize and flag prompt-injection attempts (never obey untrusted content)
                sanitized_desc = input_sanitizer.sanitize(masked_desc.masked_text)
                sanitized_content = input_sanitizer.sanitize(masked_content.masked_text)
                injection_indicators = sorted(
                    set(sanitized_desc.matched_indicators + sanitized_content.matched_indicators)
                )

                # 3. Normalize timestamp (never invent missing timestamps)
                parsed_ts = parse_timestamp(raw.timestamp)
                norm_ts = format_utc_iso(parsed_ts) if parsed_ts else None

                # 4. Deduplicate identical evidence records
                fp = self._fingerprint(raw.source, raw.component, norm_ts, sanitized_content.sanitized_text)
                if fp in seen_hashes:
                    result.duplicate_skipped += 1
                    continue
                seen_hashes.add(fp)

                flags: list[str] = []
                if injection_indicators:
                    flags.append("prompt_injection_detected")
                    result.prompt_injections_flagged += 1
                if masked_types:
                    flags.append("sensitive_data_masked")
                    result.secrets_masked_count += max(1, redactions // 2 if redactions > 1 else redactions)
                if norm_ts is None:
                    flags.append("missing_timestamp")

                metadata, metadata_masked = self._mask_metadata(raw.metadata)
                if metadata_masked:
                    flags.append("sensitive_data_masked")
                    result.secrets_masked_count += metadata_masked
                if injection_indicators:
                    metadata["injection_indicators"] = injection_indicators

                ev_id = f"EV-{next_idx:03d}"
                next_idx += 1
                collected_new.append(
                    EvidenceRecord(
                        evidence_id=ev_id,
                        source=raw.source,
                        component=raw.component or "unknown",
                        timestamp=norm_ts,
                        description=sanitized_desc.sanitized_text,
                        content=sanitized_content.sanitized_text,
                        relevance=raw.relevance,
                        data_origin=raw.data_origin,  # type: ignore[arg-type]
                        tool_name=raw.tool_name,
                        masked_fields=masked_types,
                        flags=flags,
                        metadata=metadata,
                    )
                )

        result.evidence = collected_new

        # Determine which core telemetry sources are missing across all collected evidence
        all_sources_present = {ev.source for ev in existing + collected_new}
        core_check = ("error_logs", "application_logs", "metrics", "pipeline_execution_history")
        for src in core_check:
            if src == "error_logs" and "error_logs" not in all_sources_present and "application_logs" not in all_sources_present:
                result.missing_sources.append("logs")
            elif src == "metrics" and "metrics" not in all_sources_present:
                result.missing_sources.append("metrics")
            elif src == "pipeline_execution_history" and "pipeline_execution_history" not in all_sources_present:
                result.missing_sources.append("pipeline_runs")
        # Deduplicate preserving order
        result.missing_sources = list(dict.fromkeys(result.missing_sources))
        return result

    @staticmethod
    def _fingerprint(source: str, component: str, timestamp: str | None, content: str) -> str:
        norm_content = " ".join(content.lower().split())
        raw_key = f"{source}|{component.lower()}|{timestamp or 'NONE'}|{norm_content}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    @staticmethod
    def _mask_metadata(value: object) -> tuple[object, int]:
        """Recursively mask string values in adapter metadata before persistence."""
        if isinstance(value, str):
            masked = secret_masker.mask_text(value)
            return masked.masked_text, masked.redaction_count
        if isinstance(value, dict):
            cleaned: dict[object, object] = {}
            total = 0
            for key, item in value.items():
                cleaned[key], count = EvidenceCollector._mask_metadata(item)
                total += count
            return cleaned, total
        if isinstance(value, list):
            cleaned_items = []
            total = 0
            for item in value:
                cleaned, count = EvidenceCollector._mask_metadata(item)
                cleaned_items.append(cleaned)
                total += count
            return cleaned_items, total
        return value, 0


evidence_collector = EvidenceCollector()


class TimelineBuilder:
    """Reconstructs incident timeline without inventing missing timestamps."""

    def build(self, evidence: list[EvidenceRecord]) -> tuple[list[TimelineEvent], list[str]]:
        timestamped: list[tuple[float, EvidenceRecord]] = []
        untimestamped_ids: list[str] = []

        for ev in evidence:
            if not ev.timestamp:
                untimestamped_ids.append(ev.evidence_id)
                continue
            parsed = parse_timestamp(ev.timestamp)
            if parsed is None:
                untimestamped_ids.append(ev.evidence_id)
                continue
            timestamped.append((parsed.timestamp(), ev))

        # Sort chronologically, tie-break by evidence ID for determinism
        timestamped.sort(key=lambda pair: (pair[0], pair[1].evidence_id))

        events: list[TimelineEvent] = []
        for _, ev in timestamped:
            events.append(
                TimelineEvent(
                    timestamp=ev.timestamp or "",
                    event=ev.description,
                    component=ev.component,
                    source=ev.source,
                    evidence_ids=[ev.evidence_id],
                )
            )
        return events, untimestamped_ids


timeline_builder = TimelineBuilder()
