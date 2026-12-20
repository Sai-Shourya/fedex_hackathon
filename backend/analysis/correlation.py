"""Alert correlation engine grouping related alerts and keeping unrelated alerts separate."""

from __future__ import annotations

from collections import deque

from backend.schemas.evidence_schema import AlertGroup
from backend.schemas.incident_schema import AlertInfo, IncidentBundle
from backend.utils.time_utils import minutes_between


class AlertCorrelator:
    """Correlates alerts using dependency reachability, shared components, and time proximity."""

    def __init__(self, time_window_minutes: float = 30.0) -> None:
        self.time_window_minutes = time_window_minutes

    def group_alerts(self, bundle: IncidentBundle) -> tuple[list[AlertGroup], bool]:
        alerts = bundle.all_alerts()
        if len(alerts) <= 1:
            primary = alerts[0]
            return (
                [
                    AlertGroup(
                        group_id="GRP-001",
                        primary_component=primary.component,
                        alert_count=1,
                        alert_types=[primary.type],
                        alert_messages=[primary.message],
                        correlation_reason="Single incoming alert",
                        is_primary_incident_group=True,
                    )
                ],
                False,
            )

        # Build undirected adjacency map from declared dependencies
        undirected: dict[str, set[str]] = {}
        for edge in bundle.dependencies:
            undirected.setdefault(edge.source, set()).add(edge.target)
            undirected.setdefault(edge.target, set()).add(edge.source)

        def connected(comp_a: str, comp_b: str) -> bool:
            if comp_a == comp_b:
                return True
            if comp_a not in undirected or comp_b not in undirected:
                return False
            visited = {comp_a}
            q: deque[str] = deque([comp_a])
            while q:
                cur = q.popleft()
                if cur == comp_b:
                    return True
                for nxt in undirected.get(cur, set()):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            return False

        def are_related(a: AlertInfo, b: AlertInfo) -> tuple[bool, str]:
            # Time check when both timestamps exist
            diff_min = minutes_between(a.timestamp, b.timestamp)
            time_far = diff_min is not None and diff_min > self.time_window_minutes

            if a.component == b.component and not time_far:
                return True, f"Same component '{a.component}' within correlation window"
            if connected(a.component, b.component) and not time_far:
                return True, f"Connected components ('{a.component}' and '{b.component}') within correlation window"
            # Shared distinctive error tokens inside same time window (only when not separated by long time)
            if not time_far and a.type == b.type and a.component.split("_")[0] == b.component.split("_")[0] and a.component != b.component:
                # Avoid merging unrelated subsystems that happen to share generic prefixes without graph link
                if len(a.component.split("_")[0]) > 4 and connected(a.component, b.component):
                    return True, "Related subsystem alerts within window"
            return False, "Unrelated components or outside correlation time window"

        # Connected-components clustering across alerts
        n = len(alerts)
        visited = [False] * n
        clusters: list[tuple[list[AlertInfo], list[str]]] = []

        for i in range(n):
            if visited[i]:
                continue
            visited[i] = True
            cluster = [alerts[i]]
            reasons: list[str] = []
            queue: deque[int] = deque([i])
            while queue:
                idx = queue.popleft()
                for j in range(n):
                    if visited[j]:
                        continue
                    related, reason = are_related(alerts[idx], alerts[j])
                    if related:
                        visited[j] = True
                        cluster.append(alerts[j])
                        if reason not in reasons:
                            reasons.append(reason)
                        queue.append(j)
            clusters.append((cluster, reasons or ["Standalone alert — no correlation evidence with other alerts"]))

        groups: list[AlertGroup] = []
        # Largest cluster first
        clusters.sort(key=lambda item: len(item[0]), reverse=True)
        for g_idx, (cluster, reasons) in enumerate(clusters, start=1):
            groups.append(
                AlertGroup(
                    group_id=f"GRP-{g_idx:03d}",
                    primary_component=cluster[0].component,
                    alert_count=len(cluster),
                    alert_types=list(dict.fromkeys(a.type for a in cluster)),
                    alert_messages=[a.message for a in cluster],
                    correlation_reason="; ".join(reasons),
                    is_primary_incident_group=(g_idx == 1),
                )
            )

        return groups, len(groups) > 1


alert_correlator = AlertCorrelator()
