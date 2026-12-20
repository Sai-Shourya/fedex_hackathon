"""Chronological timeline reconstruction strictly from timestamped evidence."""

from __future__ import annotations

from backend.schemas.evidence_schema import EvidenceRecord, TimelineEvent
from backend.utils.time_utils import parse_timestamp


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
