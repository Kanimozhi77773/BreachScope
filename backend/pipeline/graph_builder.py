"""
Graph Builder — builds a NetworkX directed graph and serialises it to
React Flow format for the frontend.

Node types: "ip", "user", "resource"
Edge metadata includes alert_id when the event triggered an alert.
"""
from __future__ import annotations

from collections import defaultdict

import networkx as nx

from models.schemas import LogEvent, ThreatAlert

# ---------------------------------------------------------------------------
# Canvas layout constants
# ---------------------------------------------------------------------------
LAYOUT_SCALE = 700
LAYOUT_OFFSET = 800
BOX_GAP_X = 70.0
BOX_GAP_Y = 65.0


def _estimate_node_box(G: nx.DiGraph, nid: str, alert_count: int) -> tuple[float, float]:
    """Estimate rendered React Flow node (width, height) in px from label & badges."""
    attrs = G.nodes[nid]
    label = str(attrs.get("label", nid))
    node_type = attrs.get("node_type", "ip")
    min_w = 120.0 if node_type == "user" else 130.0
    # JetBrains Mono 12px ~7.5px/char + horizontal padding (24px) + border margin
    width = max(min_w, len(label) * 7.8 + 32.0)
    height = 76.0 if (node_type == "ip" and alert_count > 0) else 66.0
    return width, height


def _compute_positions(G: nx.DiGraph, alert_counts: dict[str, set[str]]) -> dict[str, tuple[float, float]]:
    """Compute well-spaced, overlap-free (x, y) top-left coordinates for React Flow."""
    nodes = sorted(G.nodes())
    if not nodes:
        return {}
    if len(nodes) == 1:
        return {nodes[0]: (float(LAYOUT_OFFSET), float(LAYOUT_OFFSET))}

    try:
        raw_pos = nx.kamada_kawai_layout(G, scale=LAYOUT_SCALE)
    except Exception:  # noqa: BLE001
        raw_pos = nx.spring_layout(G, seed=42, k=1.5, iterations=150, scale=LAYOUT_SCALE)

    boxes = {nid: _estimate_node_box(G, nid, len(alert_counts.get(nid, set()))) for nid in nodes}
    # Store centers during separation, then convert back to top-left positions for React Flow
    centers: dict[str, list[float]] = {
        nid: [
            float(raw_pos[nid][0]) + LAYOUT_OFFSET,
            float(raw_pos[nid][1]) + LAYOUT_OFFSET,
        ]
        for nid in nodes
    }

    # Deterministic AABB separation pass using each node's actual rendered box + gap
    for _ in range(120):
        moved = False
        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                u, v = nodes[i], nodes[j]
                wu, hu = boxes[u]
                wv, hv = boxes[v]
                req_dx = (wu + wv) / 2.0 + BOX_GAP_X
                req_dy = (hu + hv) / 2.0 + BOX_GAP_Y
                dx = centers[v][0] - centers[u][0]
                dy = centers[v][1] - centers[u][1]
                ox = req_dx - abs(dx)
                oy = req_dy - abs(dy)
                if ox > 0 and oy > 0:
                    moved = True
                    if ox < oy:
                        shift = (ox / 2.0) + 1.0
                        sign = 1.0 if dx >= 0 else -1.0
                        centers[u][0] -= sign * shift
                        centers[v][0] += sign * shift
                    else:
                        shift = (oy / 2.0) + 1.0
                        sign = 1.0 if dy >= 0 else -1.0
                        centers[u][1] -= sign * shift
                        centers[v][1] += sign * shift
        if not moved:
            break

    return {
        nid: (
            round(centers[nid][0] - boxes[nid][0] / 2.0, 2),
            round(centers[nid][1] - boxes[nid][1] / 2.0, 2),
        )
        for nid in nodes
    }


def _node_id(node_type: str, label: str) -> str:
    return f"{node_type}_{label}"


def build_graph(
    events: list[LogEvent], alerts: list[ThreatAlert]
) -> dict:
    """
    Build a directed NetworkX graph from events + alerts, then serialise to
    React Flow format: {"nodes": [...], "edges": [...]}.
    """
    # Build a set of event_id → alert_id for fast lookup
    event_to_alert: dict[str, str] = {}
    for a in alerts:
        for eid in a.supporting_event_ids:
            event_to_alert[eid] = a.alert_id

    G = nx.DiGraph()

    # Node attribute accumulators
    event_counts: dict[str, int] = defaultdict(int)
    alert_counts: dict[str, set[str]] = defaultdict(set)

    # Edge data accumulator: (src_node_id, tgt_node_id) → {label, eventIds, alertIds}
    edge_data: dict[tuple[str, str], dict] = {}

    for ev in events:
        src_node = _node_id("ip", ev.source_ip)
        G.add_node(src_node, node_type="ip", label=ev.source_ip)

        alert_id = event_to_alert.get(ev.event_id)

        # Accumulate event/alert counts for the source IP node
        event_counts[src_node] += 1
        if alert_id:
            alert_counts[src_node].add(alert_id)

        # Dest IP node
        if ev.dest_ip and ev.dest_ip != ev.source_ip:
            dst_node = _node_id("ip", ev.dest_ip)
            G.add_node(dst_node, node_type="ip", label=ev.dest_ip)
            event_counts[dst_node] += 1
            if alert_id:
                alert_counts[dst_node].add(alert_id)

            # src_ip → dest_ip edge
            _accumulate_edge(
                edge_data, src_node, dst_node,
                ev.action, ev.event_id, alert_id
            )

        # Hostname node (link from user if present, otherwise from source_ip)
        host_node: str | None = None
        if ev.hostname:
            host_node = _node_id("resource", ev.hostname)
            G.add_node(host_node, node_type="resource", label=ev.hostname)
            event_counts[host_node] += 1
            if alert_id:
                alert_counts[host_node].add(alert_id)

        # User node
        user_node: str | None = None
        if ev.user:
            user_node = _node_id("user", ev.user)
            G.add_node(user_node, node_type="user", label=ev.user)
            event_counts[user_node] += 1
            if alert_id:
                alert_counts[user_node].add(alert_id)

            # source_ip → user edge
            _accumulate_edge(
                edge_data, src_node, user_node,
                "associated_with", ev.event_id, alert_id
            )

            # user → hostname edge
            if host_node:
                _accumulate_edge(
                    edge_data, user_node, host_node,
                    ev.action, ev.event_id, alert_id
                )
        elif host_node:
            # source_ip → hostname edge when no user is associated
            _accumulate_edge(
                edge_data, src_node, host_node,
                ev.action, ev.event_id, alert_id
            )

        # Resource node (connected from hostname, user, or source_ip)
        if ev.resource:
            res_node = _node_id("resource", ev.resource)
            G.add_node(res_node, node_type="resource", label=ev.resource)
            event_counts[res_node] += 1
            if alert_id:
                alert_counts[res_node].add(alert_id)
            parent_node = host_node or user_node or src_node
            if parent_node != res_node:
                _accumulate_edge(
                    edge_data, parent_node, res_node,
                    ev.action, ev.event_id, alert_id
                )

    # Add edges to graph
    for (u, v), data in edge_data.items():
        G.add_edge(u, v, **data)

    # Layout
    positions = _compute_positions(G, alert_counts)

    # Serialise nodes
    rf_nodes = []
    for nid in G.nodes():
        attrs = G.nodes[nid]
        x, y = positions.get(nid, (float(LAYOUT_OFFSET), float(LAYOUT_OFFSET)))
        rf_nodes.append({
            "id": nid,
            "type": attrs.get("node_type", "ip"),
            "data": {
                "label": attrs.get("label", nid),
                "nodeType": attrs.get("node_type", "ip"),
                "eventCount": event_counts.get(nid, 0),
                "alertCount": len(alert_counts.get(nid, set())),
            },
            "position": {
                "x": x,
                "y": y,
            },
        })

    # Serialise edges
    rf_edges = []
    edge_id_counter = 0
    for (u, v), data in edge_data.items():
        edge_id_counter += 1
        # Use first event id if available
        event_ids = list(data.get("event_ids", set()))
        alert_ids = list(data.get("alert_ids", set()))
        rf_edges.append({
            "id": f"edge_{edge_id_counter:04d}",
            "source": u,
            "target": v,
            "label": data.get("label", ""),
            "data": {
                "eventIds": sorted(event_ids),
                "alertId": alert_ids[0] if alert_ids else None,
            },
        })

    return {"nodes": rf_nodes, "edges": rf_edges}


def _accumulate_edge(
    edge_data: dict[tuple[str, str], dict],
    src: str,
    tgt: str,
    label: str,
    event_id: str,
    alert_id: str | None,
) -> None:
    """Accumulate event/alert metadata onto the edge between src and tgt."""
    key = (src, tgt)
    if key not in edge_data:
        edge_data[key] = {
            "label": label,
            "event_ids": set(),
            "alert_ids": set(),
        }
    edge_data[key]["event_ids"].add(event_id)
    if alert_id:
        edge_data[key]["alert_ids"].add(alert_id)
