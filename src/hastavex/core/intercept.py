from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal

from hastavex.core.models import FlowRecord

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


def _extension(path: str) -> str:
    last_segment = path.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
    _, dot, ext = last_segment.rpartition(".")
    return ext.lower() if dot else ""


@dataclass(frozen=True, slots=True)
class InterceptSettings:
    """Immutable so the GUI can swap in a new instance while the proxy thread reads the old one."""

    requests: bool = False
    responses: bool = False
    host_regex: str = ""
    methods: frozenset[str] = frozenset()
    skip_extensions: frozenset[str] = field(default=STATIC_EXTENSIONS)

    @property
    def enabled(self) -> bool:
        return self.requests or self.responses

    def matches(self, method: str, host: str, path: str) -> bool:
        if self.methods and method.upper() not in self.methods:
            return False
        if self.skip_extensions and _extension(path) in self.skip_extensions:
            return False
        if self.host_regex and not _compile(self.host_regex).search(host):
            return False
        return True

    def should_intercept(self, phase: Phase, method: str, host: str, path: str) -> bool:
        enabled = self.requests if phase == "request" else self.responses
        return enabled and self.matches(method, host, path)


@dataclass(slots=True)
class InterceptedMessage:
    phase: Phase
    record: FlowRecord

    @property
    def flow_id(self) -> str:
        return self.record.id
