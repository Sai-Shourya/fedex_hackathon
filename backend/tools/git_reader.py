"""Read-only adapter for Git commit history metadata (never modifies repositories)."""

from __future__ import annotations

from backend.schemas.incident_schema import IncidentBundle
from backend.tools.base_tool import RawEvidenceItem, ReadOnlyEvidenceTool


class GitReaderTool(ReadOnlyEvidenceTool):
    """Reads Git commit history supplied in the incident bundle."""

    tool_name = "git_reader"
    supported_sources = ("git_commits",)

    def fetch(self, bundle: IncidentBundle, include_local_fixtures: bool = False) -> list[RawEvidenceItem]:
        items: list[RawEvidenceItem] = []

        for commit in bundle.git_commits:
            files_part = f" | files={', '.join(commit.files_changed[:8])}" if commit.files_changed else ""
            author_part = f" by {commit.author}" if commit.author else ""
            desc = f"Commit {commit.commit_id[:10]}{author_part}: {commit.message}"
            content = f"{desc}{files_part}"
            if commit.diff_summary:
                content = f"{content}\nDiff summary: {commit.diff_summary}"

            items.append(
                RawEvidenceItem(
                    source="git_commits",
                    component=commit.component or "unknown",
                    description=desc,
                    content=content,
                    timestamp=commit.timestamp,
                    relevance=0.78,
                    data_origin="incident_bundle",
                    tool_name=self.tool_name,
                    metadata={"commit_id": commit.commit_id, "files_changed": commit.files_changed},
                )
            )

        return items
