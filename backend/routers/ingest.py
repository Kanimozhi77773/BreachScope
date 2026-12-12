"""
Ingest router — handles file upload and sample loading.

POST /api/upload   — multipart form upload (.json or .csv)
GET  /api/sample   — load synthetic_logs.json + run full analysis
"""
from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile

import session
from models.schemas import AnalysisResult, UploadResponse
from parsers import get_parser
from pipeline.correlator import correlate
from pipeline.detector import run_detection
from pipeline.graph_builder import build_graph
from pipeline.normaliser import normalise_events

router = APIRouter()

_SAMPLE_PATH = Path(__file__).parent.parent / "data" / "synthetic_logs.json"
_MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "10"))


# ---------------------------------------------------------------------------
# POST /api/upload
# ---------------------------------------------------------------------------

@router.post("/upload", response_model=UploadResponse)
async def upload_file(file: UploadFile = File(...)):
    """Accept a .json or .csv log file, parse + normalise, store in session."""
    filename = file.filename or ""
    content_type = file.content_type or "application/octet-stream"

    # Validate extension
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ("json", "csv"):
        raise HTTPException(
            status_code=400,
            detail="Only .json and .csv files are supported.",
        )

    # Read and enforce size limit
    content = await file.read()
    max_bytes = _MAX_UPLOAD_MB * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds {_MAX_UPLOAD_MB}MB limit.",
        )

    # Parse
    try:
        parser = get_parser(content_type, filename)
        raw_dicts = parser.parse(content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Normalise
    events = normalise_events(raw_dicts)
    if not events:
        raise HTTPException(status_code=422, detail="No valid events found in file.")

    # Store in session
    session_id = str(uuid.uuid4())
    session.store(session_id, "events", [e.model_dump(mode="json") for e in events])
    session.store(session_id, "filename", filename)

    return UploadResponse(
        session_id=session_id,
        total_events=len(events),
        events=events,
    )


# ---------------------------------------------------------------------------
# GET /api/sample
# ---------------------------------------------------------------------------

@router.get("/sample", response_model=AnalysisResult)
def load_sample():
    """Load synthetic_logs.json, run full analysis, return AnalysisResult."""
    if not _SAMPLE_PATH.exists():
        raise HTTPException(status_code=404, detail="Sample data file not found.")

    content = _SAMPLE_PATH.read_bytes()

    try:
        parser = get_parser("application/json", "synthetic_logs.json")
        raw_dicts = parser.parse(content)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Parse error: {exc}") from exc

    events = normalise_events(raw_dicts)
    if not events:
        raise HTTPException(status_code=500, detail="No events parsed from sample.")

    alerts = run_detection(events)
    chains = correlate(events, alerts)
    graph = build_graph(events, alerts)

    session_id = str(uuid.uuid4())
    result = _build_analysis_result(session_id, events, alerts, chains, graph)

    # Store in session for follow-up endpoint calls
    session.store(session_id, "events", [e.model_dump(mode="json") for e in events])
    session.store(session_id, "analysis", result.model_dump(mode="json"))

    return result


# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------

def _build_analysis_result(session_id, events, alerts, chains, graph):
    from datetime import datetime, timezone
    from pipeline.detector import (
        BRUTE_FORCE_THRESHOLD,  # noqa: F401
    )

    summary = _build_summary(events, alerts, chains)

    return AnalysisResult(
        session_id=session_id,
        total_events=len(events),
        threats=alerts,
        chains=chains,
        graph=graph,
        analysed_at=datetime.now(tz=timezone.utc),
        summary=summary,
    )


def _build_summary(events, alerts, chains) -> dict:
    from collections import Counter

    sev_counts = Counter(a.severity for a in alerts)
    rule_counts = Counter(a.rule_id for a in alerts)

    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "total_chains": len(chains),
        "by_severity": dict(sev_counts),
        "by_rule": dict(rule_counts),
        "event_categories": dict(
            Counter(e.event_category for e in events if e.event_category)
        ),
    }
