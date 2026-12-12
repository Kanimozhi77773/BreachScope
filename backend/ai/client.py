"""
AI client for BreachScope AI.

Uses the google-genai SDK (google.genai) — the modern replacement for
the deprecated google.generativeai package.

Checks for GEMINI_API_KEY at import time:
  - If present  → delegates to the live Gemini model.
  - If absent   → delegates to the deterministic stub.

Callers use only generate_report() and answer_question() — they never need
to know which provider is active.
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

logger = logging.getLogger("uvicorn.error")

# Load .env from the backend directory regardless of the working directory
# This ensures the key is found whether uvicorn is started from backend/ or the repo root
_ENV_PATH = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=_ENV_PATH, override=False)

_API_KEY: str | None = os.environ.get("GEMINI_API_KEY") or None
# Default to gemini-3.5-flash-lite; override via GEMINI_MODEL in .env
_MODEL_NAME: str = os.environ.get("GEMINI_MODEL") or "gemini-3.5-flash-lite"

AI_MODE: str = "live" if _API_KEY else "stub"

# Recovery cooldown (seconds) before retrying live generation after a failure.
# Metadata checks never reset runtime mode; only a successful generate_content() recovers live mode.
_RECOVERY_COOLDOWN_SECS: float = 60.0

# ---------------------------------------------------------------------------
# Lazy Gemini client setup (only if API key is present)
# Uses google.genai (google-genai SDK ≥ 1.0)
# ---------------------------------------------------------------------------

_genai_client = None
_runtime_mode: str = AI_MODE
_last_error: str | None = None
_generation_failed: bool = False
_last_failure_at: float | None = None

if _API_KEY:
    try:
        from google import genai  # type: ignore[import]

        _genai_client = genai.Client(
            api_key=_API_KEY,
            http_options={"timeout": 45000},
        )
    except Exception as _exc:  # noqa: BLE001
        # Fallback to stub if Gemini cannot be initialised
        logger.error("Failed to initialise Gemini client (%s)", type(_exc).__name__)
        AI_MODE = "stub"
        _runtime_mode = "stub"
        _last_error = type(_exc).__name__
        _generation_failed = True
        _genai_client = None


def _redact_secret(text: str) -> str:
    if _API_KEY and _API_KEY in text:
        return text.replace(_API_KEY, "[REDACTED]")
    return text


def _format_error_label(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    if code is None:
        code = getattr(exc, "status_code", None)
    if isinstance(code, int):
        return f"{type(exc).__name__} ({code})"
    return type(exc).__name__


def _record_generation_failure(operation: str, exc: Exception) -> str:
    """Update runtime mode to stub and log the exception without leaking API keys."""
    global _runtime_mode, _last_error, _generation_failed, _last_failure_at
    err_label = _format_error_label(exc)
    detail = _redact_secret(str(exc))
    _runtime_mode = "stub"
    _last_error = err_label
    _generation_failed = True
    _last_failure_at = time.monotonic()
    logger.error(
        "Gemini %s failed | error=%s | detail=%s",
        operation,
        err_label,
        detail,
    )
    return err_label


def _record_generation_success() -> None:
    """Restore runtime mode to live only after an actual generation call succeeds."""
    global _runtime_mode, _last_error, _generation_failed, _last_failure_at
    _runtime_mode = "live"
    _last_error = None
    _generation_failed = False
    _last_failure_at = None


def _should_skip_live_attempt() -> bool:
    """Return True when a recent generation failure is still within the recovery cooldown."""
    if not _generation_failed or _last_failure_at is None:
        return False
    return (time.monotonic() - _last_failure_at) < _RECOVERY_COOLDOWN_SECS


def get_ai_status() -> dict[str, Any]:
    """
    Return the current runtime AI provider status for health checks.

    Never treats metadata lookups as proof of content generation; reflects
    actual runtime failures until a generation retry succeeds after cooldown.
    """
    if AI_MODE != "live" or _genai_client is None:
        return {
            "ai_mode": "stub",
            "model": None,
            "ai_error": _last_error,
        }

    return {
        "ai_mode": _runtime_mode,
        "model": _MODEL_NAME if _runtime_mode == "live" else None,
        "ai_error": _last_error,
    }


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def generate_report(result) -> tuple[str, str]:
    """
    Generate an incident investigation report for the given AnalysisResult.

    Returns (report_markdown: str, ai_mode: str).
    """
    if AI_MODE == "live" and _genai_client is not None:
        return _gemini_report(result)
    return _stub_report(result), "stub"


def answer_question(result, question: str) -> tuple[str, list[str], str]:
    """
    Answer a forensic question about the given AnalysisResult.

    Returns (answer_markdown: str, cited_event_ids: list[str], ai_mode: str).
    """
    if AI_MODE == "live" and _genai_client is not None:
        return _gemini_chat(result, question)
    answer, event_ids = _stub_chat(result, question)
    return answer, event_ids, "stub"


# ---------------------------------------------------------------------------
# Stub delegates
# ---------------------------------------------------------------------------

def _stub_report(result) -> str:
    from ai.stub import generate_stub_report
    return generate_stub_report(result)


def _stub_chat(result, question: str) -> tuple[str, list[str]]:
    from ai.stub import answer_stub_question
    return answer_stub_question(result, question)


# ---------------------------------------------------------------------------
# Live Gemini delegates (google-genai SDK)
# ---------------------------------------------------------------------------

_TRANSIENT_ERRORS = {"ReadError", "RemoteProtocolError", "ReadTimeout", "ConnectTimeout"}


def _call_gemini(prompt: str) -> str:
    """Invoke Gemini generate_content with one quick retry on transient socket errors."""
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            response = _genai_client.models.generate_content(
                model=_MODEL_NAME,
                contents=prompt,
            )
            text = (response.text or "").strip()
            if not text:
                raise ValueError("Empty response from Gemini")
            return text
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt == 0 and type(exc).__name__ in _TRANSIENT_ERRORS:
                logger.warning("Transient Gemini transport error (%s), retrying once...", type(exc).__name__)
                time.sleep(0.5)
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _gemini_report(result) -> tuple[str, str]:
    if _should_skip_live_attempt():
        from ai.stub import generate_stub_report
        fallback = generate_stub_report(result)
        err_label = _last_error or "GeminiUnavailable"
        return (
            f"> ⚠️ **Gemini API error** — falling back to stub mode.  \n"
            f"> Error type: `{err_label}`\n\n"
            + fallback,
            "stub",
        )

    from ai.prompts import build_report_prompt
    prompt = build_report_prompt(result)
    try:
        text = _call_gemini(prompt)
        _record_generation_success()
        return text, "live"
    except Exception as exc:  # noqa: BLE001
        # Fallback to stub on API error — do NOT expose key/payload details to client
        err_label = _record_generation_failure("report generation", exc)
        from ai.stub import generate_stub_report
        fallback = generate_stub_report(result)
        return (
            f"> ⚠️ **Gemini API error** — falling back to stub mode.  \n"
            f"> Error type: `{err_label}`\n\n"
            + fallback,
            "stub",
        )


def _gemini_chat(result, question: str) -> tuple[str, list[str], str]:
    if _should_skip_live_attempt():
        from ai.stub import answer_stub_question
        answer, event_ids = answer_stub_question(result, question)
        err_label = _last_error or "GeminiUnavailable"
        return (
            f"> ⚠️ **Gemini API error** — falling back to stub mode.  \n"
            f"> Error type: `{err_label}`\n\n"
            + answer,
            event_ids,
            "stub",
        )

    from ai.prompts import build_chat_prompt
    prompt = build_chat_prompt(result, question)
    try:
        text = _call_gemini(prompt)
        _record_generation_success()
        # Pass back the top alert's supporting_event_ids as evidence references
        event_ids: list[str] = []
        if result.threats:
            event_ids = result.threats[0].supporting_event_ids[:5]
        return text, event_ids, "live"
    except Exception as exc:  # noqa: BLE001
        err_label = _record_generation_failure("chat", exc)
        from ai.stub import answer_stub_question
        answer, event_ids = answer_stub_question(result, question)
        return (
            f"> ⚠️ **Gemini API error** — falling back to stub mode.  \n"
            f"> Error type: `{err_label}`\n\n"
            + answer,
            event_ids,
            "stub",
        )
