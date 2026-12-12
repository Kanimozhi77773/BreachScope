"""
Analysis router.

POST /api/analyse             — run detection + correlation + graph
GET  /api/alerts/{session_id} — list alerts for a session
GET  /api/chains/{session_id} — list attack chains for a session
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

import session
from models.schemas import AnalyseRequest, AnalysisResult, AttackChain, ThreatAlert
from pipeline.correlator import correlate
from pipeline.detector import run_detection
from pipeline.graph_builder import build_graph
from pipeline.normaliser import normalise_events, normalise_event

router = APIRouter()


def _load_events(session_id: str):
    """Load events from session, raising 404 if not found."""
    raw_events = session.get(session_id, "events")
    if raw_events is None:
        raise HTTPException(
            status_code=404,
            detail=f"Session '{session_id}' not found. Upload a file first.",
        )
    # Events are stored as JSON-serialisable dicts; rebuild LogEvent objects
    from models.schemas import LogEvent
    return [LogEvent(**e) for e in raw_events]


# ---------------------------------------------------------------------------
# POST /api/analyse
# ---------------------------------------------------------------------------

@router.post("/analyse", response_model=AnalysisResult)
def analyse(req: AnalyseRequest):
    """Run the full detection + correlation + graph pipeline."""
    events = _load_events(req.session_id)

    alerts = run_detection(events)
    chains = correlate(events, alerts)
    graph = build_graph(events, alerts)

    from collections import Counter

    summary = {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "total_chains": len(chains),
        "by_severity": dict(Counter(a.severity for a in alerts)),
        "by_rule": dict(Counter(a.rule_id for a in alerts)),
        "event_categories": dict(
            Counter(e.event_category for e in events if e.event_category)
        ),
    }

    result = AnalysisResult(
        session_id=req.session_id,
        total_events=len(events),
        threats=alerts,
        chains=chains,
        graph=graph,
        analysed_at=datetime.now(tz=timezone.utc),
        summary=summary,
    )

    session.store(req.session_id, "analysis", result.model_dump(mode="json"))
    return result


# ---------------------------------------------------------------------------
# GET /api/alerts/{session_id}
# ---------------------------------------------------------------------------

@router.get("/alerts/{session_id}", response_model=list[ThreatAlert])
def get_alerts(session_id: str):
    """Return the list of ThreatAlerts for a session."""
    analysis_data = session.get(session_id, "analysis")
    if analysis_data is None:
        # Try to run analysis on the fly
        events = _load_events(session_id)
        alerts = run_detection(events)
        return alerts

    return [ThreatAlert(**a) for a in analysis_data["threats"]]


# ---------------------------------------------------------------------------
# GET /api/chains/{session_id}
# ---------------------------------------------------------------------------

@router.get("/chains/{session_id}", response_model=list[AttackChain])
def get_chains(session_id: str):
    """Return the list of AttackChains for a session."""
    analysis_data = session.get(session_id, "analysis")
    if analysis_data is None:
        events = _load_events(session_id)
        alerts = run_detection(events)
        chains = correlate(events, alerts)
        return chains

    return [AttackChain(**c) for c in analysis_data["chains"]]
