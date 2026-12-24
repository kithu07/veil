"""Secret redaction for anything that reaches logs, prompts or stored excerpts."""
from __future__ import annotations

import re
from typing import Any, Iterable, List, Pattern

from .canonical import DEFAULTS

REDACTED = "[REDACTED]"


class Redactor:
    """Pattern-based, so it reduces leakage of common secret shapes and cannot catch everything."""

    def __init__(self, extra_patterns: Iterable[str] = ()) -> None:
        self._patterns: List[Pattern[str]] = [
            re.compile(p) for p in [*DEFAULTS["redaction_patterns"], *extra_patterns]]
        self._keys = re.compile(DEFAULTS["redaction_keys"], re.IGNORECASE)
        self._assign = re.compile(
            r"(?<![A-Za-z0-9])(" + DEFAULTS["redaction_keys"] + r")(\s*[=:]\s*)([^\s&,;\"']{3,})", re.IGNORECASE)

    def text(self, value: str) -> str:
        for pattern in self._patterns:
            value = pattern.sub(REDACTED, value)
        return self._assign.sub(lambda m: m.group(1) + m.group(2) + REDACTED, value)

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {k: REDACTED if self._keys.search(str(k)) and v not in (None, "", [], {}) else self.value(v)
                    for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.value(v) for v in value]
        return value

    def preview(self, value: Any, limit: int = 500) -> Any:
        """Redacted copy with long strings shortened, for approval prompts."""
        value = self.value(value)
        if isinstance(value, str) and len(value) > limit:
            return value[:limit] + f"… [{len(value) - limit} more characters]"
        if isinstance(value, dict):
            return {k: self.preview(v, limit) for k, v in value.items()}
        if isinstance(value, list):
            out = [self.preview(v, limit) for v in value[:50]]
            return out + [f"… [{len(value) - 50} more items]"] if len(value) > 50 else out
        return value
