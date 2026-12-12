import json

from .base import BaseParser


class JSONParser(BaseParser):
    """Parse a JSON array or newline-delimited JSON (NDJSON)."""

    def parse(self, content: bytes) -> list[dict]:
        text = content.decode("utf-8", errors="replace").strip()
        if not text:
            return []

        # Try standard JSON array first
        try:
            data = json.loads(text)
            if isinstance(data, list):
                return [item for item in data if isinstance(item, dict)]
            if isinstance(data, dict):
                return [data]
        except json.JSONDecodeError:
            pass

        # Fall back to newline-delimited JSON (NDJSON)
        events: list[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append(obj)
            except json.JSONDecodeError:
                continue
        return events
