from abc import ABC, abstractmethod


class BaseParser(ABC):
    """Abstract base class for all log parsers."""

    @abstractmethod
    def parse(self, content: bytes) -> list[dict]:
        """Parse raw bytes and return a list of event dicts."""
        ...
