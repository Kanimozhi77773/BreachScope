from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class LogEvent(BaseModel):
    event_id: str
    timestamp: datetime
    source_ip: str
    dest_ip: str | None = None
    dest_port: int | None = None
    hostname: str | None = None
    user: str | None = None
    action: str
    resource: str | None = None
    status: str
    severity: str
    bytes_transferred: int | None = None
    file_access_count: int | None = None
    event_category: str | None = None
    raw: dict


class ThreatAlert(BaseModel):
    alert_id: str           # format: ALT-XXXX
    rule_id: str            # R001–R006
    rule_name: str
    severity: str
    source_ip: str
    timestamp: datetime
    description: str
    supporting_event_ids: list[str]
    detection_reason: str
    affected_entities: list[str]
    first_seen: datetime
    last_seen: datetime


class AttackStage(BaseModel):
    stage_name: str
    alert_id: str | None
    event_ids: list[str]
    timestamp_range: tuple[datetime, datetime]
    entities: list[str]
    confidence: str         # "observed" | "inferred"


class AttackChain(BaseModel):
    chain_id: str
    name: str
    actor_ip: str | None
    actor_user: str | None
    stages: list[AttackStage]
    affected_entities: list[str]
    detection_reasons: list[str]
    confidence: str         # "observed" | "inferred"
    hypothesis: str
    first_seen: datetime
    last_seen: datetime
    total_events: int


class AnalysisResult(BaseModel):
    session_id: str
    total_events: int
    threats: list[ThreatAlert]
    chains: list[AttackChain]
    graph: dict             # React Flow format: {nodes, edges}
    analysed_at: datetime
    summary: dict           # counts by severity, by rule, etc.


# ---------------------------------------------------------------------------
# API request/response wrappers
# ---------------------------------------------------------------------------

class UploadResponse(BaseModel):
    session_id: str
    total_events: int
    events: list[LogEvent]


class AnalyseRequest(BaseModel):
    session_id: str


class ChatRequest(BaseModel):
    question: str


class ChatResponse(BaseModel):
    answer: str
    event_ids: list[str]
    ai_mode: str
