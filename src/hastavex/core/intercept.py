from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, Literal

from hastavex.core.models import FlowRecord, path_extension
from hastavex.core.scope import Scope

Phase = Literal["request", "response"]

STATIC_EXTENSIONS = frozenset(
    {
        "js", "css", "map",
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif",
        "woff", "woff2", "ttf", "otf", "eot",
        "mp3", "mp4", "webm", "ogg",
    }
)  # fmt: skip


@lru_cache(maxsize=32)
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def validate_regex(pattern: str) -> str | None:
    """Return an error message if ``pattern`` is not a valid regex."""
    try:
        _compile(pattern)
    except re.error as exc:
        return str(exc)
    return None


@dataclass(frozen=True, slots=True)
class InterceptSettings:
    """Immutable so the GUI can swap in a new instance while the proxy thread reads the old one."""

    requests: bool = False
    responses: bool = False
    host_regex: str = ""
    methods: frozenset[str] = frozenset()
    skip_extensions: frozenset[str] = field(default=STATIC_EXTENSIONS)
    scope: Scope | None = None
    """When set, only in-scope messages are intercepted."""

    @property
    def enabled(self) -> bool:
        return self.requests or self.responses

    def matches(self, method: str, scheme: str, host: str, port: int, path: str) -> bool:
        if self.methods and method.upper() not in self.methods:
            return False
        if self.skip_extensions and path_extension(path) in self.skip_extensions:
            return False
        if self.host_regex and not _compile(self.host_regex).search(host):
            return False
        return self.scope is None or self.scope.contains(scheme, host, port, path)

    def should_intercept(
        self, phase: Phase, method: str, scheme: str, host: str, port: int, path: str
    ) -> bool:
        enabled = self.requests if phase == "request" else self.responses
        return enabled and self.matches(method, scheme, host, port, path)

    def rules_dict(self) -> dict[str, Any]:
        """The persistent part of the settings (on/off switches are deliberately not saved)."""
        return {
            "host_regex": self.host_regex,
            "methods": sorted(self.methods),
            "skip_extensions": sorted(self.skip_extensions),
        }

    def with_rules(self, data: dict[str, Any]) -> InterceptSettings:
        return replace(
            self,
            host_regex=data.get("host_regex", ""),
            methods=frozenset(data.get("methods", ())),
            skip_extensions=frozenset(data.get("skip_extensions", STATIC_EXTENSIONS)),
        )


@dataclass(slots=True)
class InterceptedMessage:
    phase: Phase
    record: FlowRecord

    @property
    def flow_id(self) -> str:
        return self.record.id
