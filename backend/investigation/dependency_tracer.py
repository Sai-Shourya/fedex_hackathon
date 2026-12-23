"""Cycle-safe upstream/downstream dependency tracer and first-affected component locator."""

from __future__ import annotations

from collections import deque

from backend.schemas.evidence_schema import DependencyAnalysis, EvidenceRecord
from backend.schemas.incident_schema import IncidentBundle
from backend.utils.time_utils import parse_timestamp


class DependencyTracer:
    """Traces directed platform dependencies safely, detecting cycles without infinite loops."""

    def analyze(
        self,
        bundle: IncidentBundle,
        evidence: list[EvidenceRecord],
        anchor_component: str | None = None,
    ) -> DependencyAnalysis:
        nodes: set[str] = {c.name for c in bundle.components}
        for edge in bundle.dependencies:
            nodes.add(edge.source)
            nodes.add(edge.target)
        for alert in bundle.all_alerts():
            nodes.add(alert.component)

        anchor = anchor_component or bundle.primary_alert().component
        nodes.add(anchor)

        forward: dict[str, list[str]] = {n: [] for n in sorted(nodes)}
        backward: dict[str, list[str]] = {n: [] for n in sorted(nodes)}
        for edge in bundle.dependencies:
            if edge.target not in forward[edge.source]:
                forward[edge.source].append(edge.target)
            if edge.source not in backward[edge.target]:
                backward[edge.target].append(edge.source)

        # 1. Detect directed cycles using iterative/bounded DFS coloring
        cycles = self._detect_cycles(forward)

        # 2. Identify components with direct failure/error evidence
        failing_scores: dict[str, tuple[float, float]] = {}  # comp -> (severity_rank, earliest_ts_epoch)
        for ev in evidence:
            if "prompt_injection_detected" in ev.flags:
                continue
            comp = ev.component
            if not comp or comp == "unknown":
                continue
            is_hard_fail = self._evidence_indicates_failure(ev)
            if not is_hard_fail:
                continue
            dt = parse_timestamp(ev.timestamp)
            ts_val = dt.timestamp() if dt else float("inf")
            score = self._failure_weight(ev)
            prev = failing_scores.get(comp)
            if prev is None or (ts_val < prev[1] - 1.0) or (abs(ts_val - prev[1]) <= 1.0 and score > prev[0]):
                failing_scores[comp] = (score, ts_val)

        # 3. Compute upstream & downstream reachability for every node (BFS with visited set -> cycle-safe)
        upstream_map: dict[str, list[str]] = {}
        downstream_map: dict[str, list[str]] = {}
        for node in sorted(nodes):
            upstream_map[node] = self._bfs_reachable(node, backward)
            downstream_map[node] = self._bfs_reachable(node, forward)

        # 4. Identify first affected component:
        #    Prefer upstream nodes of `anchor` (or earliest failing node across connected graph)
        #    that have direct failure evidence, falling back to anchor.
        first_affected = self._pick_first_affected(anchor, upstream_map, failing_scores, forward, backward)

        # 5. Affected components = first_affected + all its downstream dependents + any other failing nodes
        affected: list[str] = []
        seen_aff: set[str] = set()
        if first_affected:
            for node in [first_affected] + downstream_map.get(first_affected, []):
                if node not in seen_aff:
                    affected.append(node)
                    seen_aff.add(node)
        for comp in failing_scores:
            if comp in nodes and comp not in seen_aff:
                affected.append(comp)
                seen_aff.add(comp)
        if anchor in nodes and anchor not in seen_aff:
            affected.append(anchor)

        # Also preserve propagation order starting from first_affected via BFS
        propagation_order = self._build_propagation_order(first_affected, forward, set(affected))
        isolated = [n for n in sorted(nodes) if not forward[n] and not backward[n]]

        return DependencyAnalysis(
            upstream_dependencies=upstream_map,
            downstream_dependencies=downstream_map,
            affected_components=affected,
            first_affected_component=first_affected,
            propagation_order=propagation_order,
            cycles_detected=cycles,
            has_cycle=bool(cycles),
            isolated_components=isolated,
        )

    @staticmethod
    def _bfs_reachable(start: str, adj: dict[str, list[str]]) -> list[str]:
        visited: set[str] = {start}
        order: list[str] = []
        queue: deque[str] = deque(adj.get(start, []))
        while queue:
            node = queue.popleft()
            if node in visited:
                continue
            visited.add(node)
            order.append(node)
            for nxt in adj.get(node, []):
                if nxt not in visited:
                    queue.append(nxt)
        return order

    @staticmethod
    def _detect_cycles(adj: dict[str, list[str]]) -> list[list[str]]:
        """Detect unique directed cycles safely using DFS 3-color marking."""
        WHITE, GRAY, BLACK = 0, 1, 2
        color: dict[str, int] = {n: WHITE for n in adj}
        stack: list[str] = []
        cycles: list[list[str]] = []
        seen_signatures: set[tuple[str, ...]] = set()

        def dfs(node: str) -> None:
            color[node] = GRAY
            stack.append(node)
            for nxt in adj.get(node, []):
                state = color.get(nxt, WHITE)
                if state == WHITE:
                    dfs(nxt)
                elif state == GRAY:
                    idx = stack.index(nxt)
                    cycle = stack[idx:] + [nxt]
                    sig = tuple(sorted(stack[idx:]))
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        cycles.append(cycle)
            stack.pop()
            color[node] = BLACK

        for node in sorted(adj):
            if color[node] == WHITE:
                dfs(node)
        return cycles

    @staticmethod
    def _evidence_indicates_failure(ev: EvidenceRecord) -> bool:
        if ev.source == "error_logs":
            return str(ev.metadata.get("level", "ERROR")).upper() in {"ERROR", "FATAL", "CRITICAL"}
        if ev.source == "pipeline_execution_history" and ev.metadata.get("failed"):
            return True
        if ev.source == "metrics" and ev.metadata.get("breached"):
            return True
        if ev.source == "source_data" and ev.metadata.get("has_anomaly"):
            return True
        text = ev.description.lower()
        return any(k in text for k in ("fail", "error", "denied", "429", "503", "timeout", "crash", "exception", "corrupt"))

    @staticmethod
    def _failure_weight(ev: EvidenceRecord) -> float:
        if ev.source == "error_logs":
            return 1.0
        if ev.source == "pipeline_execution_history" and ev.metadata.get("failed"):
            return 0.95
        if ev.source == "source_data" and ev.metadata.get("has_anomaly"):
            return 0.85
        if ev.source == "metrics" and ev.metadata.get("breached"):
            return 0.75
        return 0.5

    def _pick_first_affected(
        self,
        anchor: str,
        upstream_map: dict[str, list[str]],
        failing_scores: dict[str, tuple[float, float]],
        forward: dict[str, list[str]],
        backward: dict[str, list[str]],
    ) -> str:
        # Candidates in anchor's upstream cone plus anchor itself
        upstream_candidates = set(upstream_map.get(anchor, [])) | {anchor}
        failing_in_cone = [c for c in failing_scores if c in upstream_candidates]

        if failing_in_cone:
            # Prefer nodes with no failing upstream predecessor (rootmost failing node), then earliest timestamp
            def rank(comp: str) -> tuple[int, float, float]:
                has_failing_upstream = 1 if any(
                    u in failing_scores and u != comp for u in upstream_map.get(comp, [])
                ) else 0
                score, ts = failing_scores[comp]
                # Prefer direct error/pipeline failure over downstream staleness metric
                return (has_failing_upstream, ts, -score)

            failing_in_cone.sort(key=rank)
            return failing_in_cone[0]

        # If no failing node in upstream cone, check global failing nodes connected or standalone
        if failing_scores:
            best = sorted(failing_scores.items(), key=lambda kv: (kv[1][1], -kv[1][0]))[0][0]
            return best

        return anchor

    @staticmethod
    def _build_propagation_order(
        start: str | None,
        forward: dict[str, list[str]],
        allowed: set[str],
    ) -> list[str]:
        if not start:
            return sorted(allowed)
        visited: set[str] = set()
        order: list[str] = []
        queue: deque[str] = deque([start])
        while queue:
            node = queue.popleft()
            if node in visited:
                continue
            visited.add(node)
            if node in allowed:
                order.append(node)
            for nxt in forward.get(node, []):
                if nxt not in visited:
                    queue.append(nxt)
        for node in sorted(allowed):
            if node not in visited:
                order.append(node)
        return order


dependency_tracer = DependencyTracer()
