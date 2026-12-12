"""
In-memory session cache for BreachScope.

Each session is a dict keyed by session_id.  Values are dicts of
arbitrary key → value pairs (events, analysis results, etc.).
"""
from __future__ import annotations

from typing import Any

_cache: dict[str, dict[str, Any]] = {}


# ---------------------------------------------------------------------------
# Low-level key/value helpers
# ---------------------------------------------------------------------------

def store(session_id: str, key: str, value: Any) -> None:
    """Set *key* on the session identified by *session_id*."""
    if session_id not in _cache:
        _cache[session_id] = {}
    _cache[session_id][key] = value


def get(session_id: str, key: str) -> Any | None:
    """Return the value for *key* in *session_id*, or None if absent."""
    return _cache.get(session_id, {}).get(key)


def exists(session_id: str) -> bool:
    """Return True if *session_id* has been created."""
    return session_id in _cache


# ---------------------------------------------------------------------------
# Session-level helpers
# ---------------------------------------------------------------------------

def get_session(session_id: str) -> dict | None:
    """Return the entire session dict, or None if it doesn't exist."""
    return _cache.get(session_id)


def store_session(session_id: str, data: dict) -> None:
    """Replace (or create) the entire session dict for *session_id*."""
    _cache[session_id] = data


def delete_session(session_id: str) -> None:
    """Remove *session_id* from the cache (no-op if it doesn't exist)."""
    _cache.pop(session_id, None)
