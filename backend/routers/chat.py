"""
Chat router.

POST /api/chat/{session_id} — answer a forensic question about the session.
Delegates to the AI client which uses live Gemini or the deterministic stub
depending on whether GEMINI_API_KEY is configured.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

import session
from models.schemas import AnalysisResult, ChatRequest, ChatResponse

router = APIRouter()


def _load_analysis(session_id: str) -> AnalysisResult:
    """Load a stored AnalysisResult from the session cache, or raise 404."""
    analysis_data = session.get(session_id, "analysis")
    if analysis_data is None:
        raw_events = session.get(session_id, "events")
        if raw_events is None:
            raise HTTPException(
                status_code=404,
                detail=f"Session '{session_id}' not found. Upload a file or load the sample first.",
            )
        # Auto-run analysis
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


@router.post("/chat/{session_id}", response_model=ChatResponse)
def chat(session_id: str, req: ChatRequest) -> ChatResponse:
    """
    Answer a forensic question about the session using evidence from the logs.

    Uses Gemini AI if GEMINI_API_KEY is configured, otherwise returns a
    deterministic evidence-grounded answer from the stub provider.
    """
    if not req.question or not req.question.strip():
        raise HTTPException(status_code=400, detail="Question must not be empty.")

    result = _load_analysis(session_id)

    from ai.client import answer_question
    answer, event_ids, ai_mode = answer_question(result, req.question.strip())

    return ChatResponse(
        answer=answer,
        event_ids=event_ids,
        ai_mode=ai_mode,
    )
