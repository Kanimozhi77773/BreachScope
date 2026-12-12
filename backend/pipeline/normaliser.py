"""
Normaliser — maps raw parser dicts to LogEvent models.

Supports both camelCase and snake_case input keys.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from models.schemas import LogEvent

# ---------------------------------------------------------------------------
# Field alias map: canonical name → list of accepted input keys
# ---------------------------------------------------------------------------
_ALIASES: dict[str, list[str]] = {
    "event_id":          ["event_id", "eventId", "id"],
    "timestamp":         ["timestamp", "ts", "time", "eventTime", "event_time"],
    "source_ip":         ["source_ip", "sourceIp", "src_ip", "srcIp", "src"],
    "dest_ip":           ["dest_ip", "destIp", "dst_ip", "dstIp", "dst", "destination_ip"],
    "dest_port":         ["dest_port", "destPort", "dst_port", "dstPort", "port"],
    "hostname":          ["hostname", "host", "hostName", "computer"],
    "user":              ["user", "username", "userName", "user_name", "account"],
    "action":            ["action", "event_type", "eventType", "activity"],
    "resource":          ["resource", "file", "path", "object"],
    "status":            ["status", "result", "outcome"],
    "severity":          ["severity", "risk", "level", "sev"],
    "bytes_transferred": ["bytes_transferred", "bytesTransferred", "bytes", "size"],
    "file_access_count": ["file_access_count", "fileAccessCount", "file_count", "fileCount"],
    "event_category":    ["event_category", "eventCategory", "category", "type"],
    "raw":               ["raw"],
}

_REQUIRED = {"event_id", "timestamp", "source_ip", "action", "status", "severity"}


def _extract(raw: dict[str, Any], field: str) -> Any:
    """Return the first matching value for *field* from *raw*, or None."""
    for alias in _ALIASES.get(field, [field]):
        if alias in raw:
            return raw[alias]
    return None


def _parse_timestamp(value: Any) -> datetime:
    """Parse an ISO 8601 string or return a datetime directly."""
    if isinstance(value, datetime):
        # Ensure it's timezone-aware
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    text = str(value).strip()
    # Replace trailing Z with +00:00 for Python 3.10 compat
    text = text.replace("Z", "+00:00")
    return datetime.fromisoformat(text)


def normalise_event(raw: dict[str, Any]) -> LogEvent:
    """Map a single raw dict to a LogEvent.

    Raises ValueError for missing required fields.
    """
    # Validate required fields
    missing: list[str] = []
    for field in _REQUIRED:
        if _extract(raw, field) is None:
            missing.append(field)
    if missing:
        raise ValueError(
            f"Event missing required fields: {missing!r}. Got keys: {list(raw.keys())}"
        )

    # Build kwargs
    kwargs: dict[str, Any] = {}
    for field in [
        "event_id", "source_ip", "dest_ip", "hostname", "user",
        "action", "resource", "status", "severity",
        "event_category",
    ]:
        kwargs[field] = _extract(raw, field)

    # Numeric fields
    for field in ["dest_port", "bytes_transferred", "file_access_count"]:
        val = _extract(raw, field)
        if val is not None:
            try:
                kwargs[field] = int(val)
            except (TypeError, ValueError):
                kwargs[field] = None
        else:
            kwargs[field] = None

    # Timestamp
    kwargs["timestamp"] = _parse_timestamp(_extract(raw, "timestamp"))

    # Raw dict — use the original input if no "raw" key present
    kwargs["raw"] = _extract(raw, "raw") or raw

    return LogEvent(**kwargs)


def normalise_events(raw_dicts: list[dict]) -> list[LogEvent]:
    """Normalise a list of raw dicts to LogEvent models.

    Skips events that fail validation and logs a warning.
    """
    events: list[LogEvent] = []
    for i, raw in enumerate(raw_dicts):
        try:
            events.append(normalise_event(raw))
        except (ValueError, Exception) as exc:  # noqa: BLE001
            print(f"[normaliser] Skipping event at index {i}: {exc}")
    return events
