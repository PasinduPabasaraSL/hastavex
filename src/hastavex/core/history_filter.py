from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Any

from hastavex.core.models import FlowSummary, path_extension
from hastavex.core.scope import Scope

NO_RESPONSE = 0
"""Status class for flows without a response (pending, failed or dropped)."""
ALL_STATUS_CLASSES = frozenset({NO_RESPONSE, 1, 2, 3, 4, 5})


@lru_cache(maxsize=16)
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def status_class(summary: FlowSummary) -> int:
    return summary.status // 100 if summary.status else NO_RESPONSE


@dataclass(frozen=True, slots=True)
class HistoryFilter:
    text: str = ""
    regex: bool = False
    search_bodies: bool = False
    in_scope_only: bool = False
    status_classes: frozenset[int] = ALL_STATUS_CLASSES
    hide_extensions: frozenset[str] = frozenset()
    only_annotated: bool = False

    def validate(self) -> str | None:
        if self.regex and self.text:
            try:
                _compile(self.text)
            except re.error as exc:
                return f"Invalid regex: {exc}"
        return None

    def accepts(self, summary: FlowSummary, scope: Scope, body_match: bool = False) -> bool:
        """``body_match`` says whether the flow's headers/bodies contain ``text``."""
        if status_class(summary) not in self.status_classes:
            return False
        if self.only_annotated and not (summary.highlight or summary.comment):
            return False
        if self.hide_extensions and path_extension(summary.path) in self.hide_extensions:
            return False
        if self.in_scope_only and not scope.contains(
            summary.scheme, summary.host, summary.port, summary.path
        ):
            return False
        if not self.text:
            return True
        if self.search_bodies and body_match:
            return True
        return self._text_matches(summary)

    def _text_matches(self, summary: FlowSummary) -> bool:
        """Each field is matched on its own, so ``^`` and ``$`` anchor to that field."""
        fields = (
            f"{summary.method} {summary.url}",
            str(summary.status or ""),
            summary.mime,
            summary.comment,
            *summary.tags,
            summary.error or "",
        )
        if self.regex:
            pattern = _compile(self.text)
            return any(pattern.search(field) for field in fields)
        needle = self.text.lower()
        return any(needle in field.lower() for field in fields)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status_classes"] = sorted(self.status_classes)
        data["hide_extensions"] = sorted(self.hide_extensions)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HistoryFilter:
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        known["status_classes"] = frozenset(known.get("status_classes", ALL_STATUS_CLASSES))
        known["hide_extensions"] = frozenset(known.get("hide_extensions", ()))
        return cls(**known)
