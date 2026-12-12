from .base import BaseParser
from .json_parser import JSONParser
from .csv_parser import CSVParser


def get_parser(content_type: str, filename: str = "") -> BaseParser:
    """
    Return the appropriate parser for the given content type / filename.

    Supports:
      - application/json  → JSONParser
      - text/csv          → CSVParser
      - application/octet-stream with .json/.csv extension fallback
    """
    ct = (content_type or "").lower().split(";")[0].strip()
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

    if ct == "application/json" or (ct == "application/octet-stream" and ext == "json"):
        return JSONParser()
    if ct == "text/csv" or (ct == "application/octet-stream" and ext == "csv"):
        return CSVParser()

    # Last-resort: sniff by extension
    if ext == "json":
        return JSONParser()
    if ext == "csv":
        return CSVParser()

    raise ValueError(
        f"Unsupported content type '{content_type}' and filename '{filename}'. "
        "Expected application/json or text/csv."
    )


__all__ = ["BaseParser", "JSONParser", "CSVParser", "get_parser"]
