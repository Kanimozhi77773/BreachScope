"""
Correlator — groups ThreatAlerts into AttackChains using a NetworkX graph.

Correlation signals:
  - Shared source_ip
  - Shared user (from affected_entities)
  - Temporal proximity (within 30 min)

Each connected component becomes an AttackChain.
"""
from __future__ import annotations

import itertools
from collections import Counter, defaultdict
from datetime import datetime, timezone

import networkx as nx

from models.schemas import AttackChain, AttackStage, LogEvent, ThreatAlert

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
TEMPORAL_PROXIMITY_SECS = 1800  # 30 min

_STAGE_MAP: dict[str, str] = {
    "R002": "Reconnaissance",
    "R001": "Brute Force",
    "R006": "Initial Access",
    "R003": "Privilege Escalation",
    "R004": "Lateral Movement",
    "R005": "Data Exfiltration",
}

_STAGE_ORDER = [
    "Reconnaissance",
    "Brute Force",
    "Initial Access",
    "Privilege Escalation",
    "Lateral Movement",
    "Data Exfiltration",
]

_chain_counter = itertools.count(1)


def _next_chain_id() -> str:
    return f"CHN-{next(_chain_counter):04d}"


def _ts(dt: datetime) -> float:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


# ---------------------------------------------------------------------------
# Build the event lookup
# ---------------------------------------------------------------------------

def _build_event_map(events: list[LogEvent]) -> dict[str, LogEvent]:
    return {e.event_id: e for e in events}


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def _build_alert_graph(alerts: list[ThreatAlert]) -> nx.Graph:
    """
    Build an undirected graph where nodes are alert_ids.
    Edges have a 'label' attribute describing the correlation reason.
    """
    G: nx.Graph = nx.Graph()
    for a in alerts:
        G.add_node(a.alert_id, alert=a)

    # Index alerts by source_ip, user, and timestamp
    by_ip: dict[str, list[ThreatAlert]] = defaultdict(list)
    by_user: dict[str, list[ThreatAlert]] = defaultdict(list)

    for a in alerts:
        by_ip[a.source_ip].append(a)
        for entity in a.affected_entities:
            # Heuristic: entities that look like usernames (not IPs) are users
            if not _looks_like_ip(entity):
                by_user[entity].append(a)

    # Shared source_ip edges
    for ip, ip_alerts in by_ip.items():
        for a1, a2 in itertools.combinations(ip_alerts, 2):
            _add_edge(G, a1.alert_id, a2.alert_id, "shared_source_ip")

    # Shared user edges
    for user, user_alerts in by_user.items():
        for a1, a2 in itertools.combinations(user_alerts, 2):
            _add_edge(G, a1.alert_id, a2.alert_id, "shared_user")

    # Temporal proximity edges
    sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)
    for i, a1 in enumerate(sorted_alerts):
        for a2 in sorted_alerts[i + 1:]:
            gap = abs(_ts(a2.timestamp) - _ts(a1.timestamp))
            if gap <= TEMPORAL_PROXIMITY_SECS:
                _add_edge(G, a1.alert_id, a2.alert_id, "temporal_proximity")
            elif _ts(a2.timestamp) - _ts(a1.timestamp) > TEMPORAL_PROXIMITY_SECS:
                break  # sorted, so no point continuing

    return G


def _add_edge(G: nx.Graph, u: str, v: str, label: str) -> None:
    if G.has_edge(u, v):
        existing = G[u][v].get("labels", [])
        if label not in existing:
            existing.append(label)
        G[u][v]["labels"] = existing
    else:
        G.add_edge(u, v, labels=[label])


def _looks_like_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() for p in parts)


# ---------------------------------------------------------------------------
# Chain construction from connected components
# ---------------------------------------------------------------------------

def _component_to_chain(
    alert_ids: list[str],
    alert_map: dict[str, ThreatAlert],
    event_map: dict[str, LogEvent],
    G: nx.Graph,
) -> AttackChain:
    global _chain_counter

    member_alerts = [alert_map[aid] for aid in alert_ids]

    # Collect all supporting events (preserving chronological order)
    all_event_ids_seen: set[str] = set()
    all_event_ids: list[str] = []
    for a in sorted(member_alerts, key=lambda a: a.timestamp):
        for eid in a.supporting_event_ids:
            if eid not in all_event_ids_seen:
                all_event_ids_seen.add(eid)
                all_event_ids.append(eid)

    # Collect detection reasons (from edge labels)
    edge_labels: set[str] = set()
    for a1, a2 in itertools.combinations(alert_ids, 2):
        if G.has_edge(a1, a2):
            for lbl in G[a1][a2].get("labels", []):
                edge_labels.add(lbl)

    detection_reasons = sorted(edge_labels)

    # Collect affected entities
    all_entities: set[str] = set()
    for a in member_alerts:
        all_entities.update(a.affected_entities)

    # Actor identification
    ip_counts = Counter(a.source_ip for a in member_alerts)
    actor_ip = ip_counts.most_common(1)[0][0] if ip_counts else None

    # Find actor_user from R001/R006 alerts
    actor_user: str | None = None
    for a in member_alerts:
        if a.rule_id in ("R001", "R006"):
            for ent in a.affected_entities:
                if not _looks_like_ip(ent):
                    actor_user = ent
                    break
        if actor_user:
            break

    # Build stages (one per rule, in attack order)
    rule_to_alerts: dict[str, list[ThreatAlert]] = defaultdict(list)
    for a in member_alerts:
        rule_to_alerts[a.rule_id].append(a)

    stages: list[AttackStage] = []
    for rule_id, stage_name in _STAGE_MAP.items():
        rule_alerts = rule_to_alerts.get(rule_id, [])
        if not rule_alerts:
            continue
        stage_event_ids: list[str] = []
        stage_seen: set[str] = set()
        for a in sorted(rule_alerts, key=lambda a: a.timestamp):
            for eid in a.supporting_event_ids:
                if eid not in stage_seen:
                    stage_seen.add(eid)
                    stage_event_ids.append(eid)

        # Look up actual events for timestamp range
        stage_events = [event_map[eid] for eid in stage_event_ids if eid in event_map]
        if stage_events:
            ts_min = min(e.timestamp for e in stage_events)
            ts_max = max(e.timestamp for e in stage_events)
        else:
            ts_min = ts_max = rule_alerts[0].timestamp

        stage_entities: set[str] = set()
        for a in rule_alerts:
            stage_entities.update(a.affected_entities)

        stages.append(AttackStage(
            stage_name=stage_name,
            alert_id=rule_alerts[0].alert_id,
            event_ids=stage_event_ids,
            timestamp_range=(ts_min, ts_max),
            entities=sorted(stage_entities),
            confidence="observed",
        ))

    # Sort stages chronologically by their first timestamp
    stages.sort(key=lambda s: s.timestamp_range[0])

    # Confidence
    direct_rule_matches = len(set(a.rule_id for a in member_alerts))
    confidence = "observed" if direct_rule_matches >= 2 else "inferred"

    # Chain name
    stage_names = [s.stage_name for s in stages]
    if len(stage_names) >= 3:
        chain_name = f"Multi-Stage Attack: {' → '.join(stage_names[:3])}"
    elif len(stage_names) == 2:
        chain_name = f"Attack Chain: {' → '.join(stage_names)}"
    else:
        chain_name = f"Attack: {stage_names[0]}" if stage_names else "Unknown Attack"

    # Hypothesis
    hypothesis = _build_hypothesis(actor_ip, actor_user, stage_names, member_alerts)

    # Timestamps
    all_times = [a.timestamp for a in member_alerts]
    first_seen = min(all_times)
    last_seen = max(all_times)

    return AttackChain(
        chain_id=_next_chain_id(),
        name=chain_name,
        actor_ip=actor_ip,
        actor_user=actor_user,
        stages=stages,
        affected_entities=sorted(all_entities),
        detection_reasons=detection_reasons,
        confidence=confidence,
        hypothesis=hypothesis,
        first_seen=first_seen,
        last_seen=last_seen,
        total_events=len(all_event_ids),
    )


def _build_hypothesis(
    actor_ip: str | None,
    actor_user: str | None,
    stage_names: list[str],
    alerts: list[ThreatAlert],
) -> str:
    actor = actor_user or actor_ip or "Unknown actor"
    if stage_names:
        stages_str = ", ".join(stage_names)
        return (
            f"Threat actor '{actor}' conducted a multi-stage attack involving: "
            f"{stages_str}. "
            f"The attacker likely used {alerts[0].rule_name.lower()} as an "
            f"initial technique and progressed through {len(stage_names)} stages."
        )
    return f"Suspicious activity detected from actor '{actor}'."


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def correlate(
    events: list[LogEvent], alerts: list[ThreatAlert]
) -> list[AttackChain]:
    """Group alerts into attack chains using graph-based correlation."""
    global _chain_counter
    _chain_counter = itertools.count(1)

    if not alerts:
        return []

    event_map = _build_event_map(events)
    alert_map = {a.alert_id: a for a in alerts}

    G = _build_alert_graph(alerts)

    chains: list[AttackChain] = []
    for component in nx.connected_components(G):
        chain = _component_to_chain(
            list(component), alert_map, event_map, G
        )
        chains.append(chain)

    # Sort chains by first_seen
    chains.sort(key=lambda c: c.first_seen)
    return chains
