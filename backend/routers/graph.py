"""
Graph router.

GET /api/graph/{session_id} — return React Flow graph for a session
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

import session
from pipeline.detector import run_detection
from pipeline.correlator import correlate
from pipeline.graph_builder import build_graph

router = APIRouter()


@router.get("/graph/{session_id}")
def get_graph(session_id: str) -> dict:
    """Return React Flow {nodes, edges} for the session."""
    analysis_data = session.get(session_id, "analysis")
    if analysis_data is not None:
        return analysis_data["graph"]

    # Compute on the fly
    raw_events = session.get(session_id, "events")
    if raw_events is None:
        raise HTTPException(
            status_code=404,
            detail=f"Session '{session_id}' not found.",
        )

    from models.schemas import LogEvent
    events = [LogEvent(**e) for e in raw_events]
    alerts = run_detection(events)
    chains = correlate(events, alerts)
    graph = build_graph(events, alerts)
    return graph
