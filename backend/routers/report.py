"""
Report router.

POST /api/report/{session_id} — generate an AI-powered incident investigation report.
Delegates to the AI client which uses live Gemini or the deterministic stub
depending on whether GEMINI_API_KEY is configured.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

import session
from models.schemas import AnalysisResult

router = APIRouter()


def _load_analysis(session_id: str) -> AnalysisResult:
    """Load a stored AnalysisResult from the session cache, or raise 404."""
    analysis_data = session.get(session_id, "analysis")
    if analysis_data is None:
        # Try to auto-run analysis if events are present
        raw_events = session.get(session_id, "events")
        if raw_events is None:
            raise HTTPException(
                status_code=404,
                detail=f"Session '{session_id}' not found. Upload a file or load the sample first.",
            )
        # Run analysis on the fly
        from datetime import datetime, timezone
        from collections import Counter
        from models.schemas import LogEvent
        from pipeline.detector import run_detection
        from pipeline.correlator import correlate
        from pipeline.graph_builder import build_graph

        events = [LogEvent(**e) for e in raw_events]
        alerts = run_detection(events)
        chains = correlate(events, alerts)
        graph = build_graph(events, alerts)
        summary = {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "total_chains": len(chains),
            "by_severity": dict(Counter(a.severity for a in alerts)),
            "by_rule": dict(Counter(a.rule_id for a in alerts)),
            "event_categories": dict(Counter(e.event_category for e in events if e.event_category)),
        }
        result = AnalysisResult(
            session_id=session_id,
            total_events=len(events),
            threats=alerts,
            chains=chains,
            graph=graph,
            analysed_at=datetime.now(tz=timezone.utc),
            summary=summary,
        )
        session.store(session_id, "analysis", result.model_dump(mode="json"))
        return result

    return AnalysisResult(**analysis_data)


@router.post("/report/{session_id}")
def generate_report(session_id: str) -> dict:
    """
    Generate a structured incident investigation report.

    Uses Gemini AI if GEMINI_API_KEY is configured, otherwise returns a
    deterministic evidence-grounded stub report.
    """
    result = _load_analysis(session_id)

    from ai.client import generate_report as ai_generate_report
    report_text, ai_mode = ai_generate_report(result)

    return {
        "report": report_text,
        "ai_mode": ai_mode,
        "session_id": session_id,
        "total_events": result.total_events,
        "total_alerts": len(result.threats),
    }
