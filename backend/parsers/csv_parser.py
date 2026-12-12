import io

import pandas as pd

from .base import BaseParser


class CSVParser(BaseParser):
    """Parse CSV content with a header row using pandas."""

    def parse(self, content: bytes) -> list[dict]:
        text = content.decode("utf-8", errors="replace")
        if not text.strip():
            return []

        df = pd.read_csv(io.StringIO(text))
        # Replace NaN with None so values serialise as JSON null
        df = df.where(pd.notnull(df), None)
        return df.to_dict(orient="records")
