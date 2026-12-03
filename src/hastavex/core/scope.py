"""Target scope: which hosts and paths the user is testing."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from typing import Any, Literal
from urllib.parse import urlsplit

Scheme = Literal["any", "http", "https"]
_DEFAULT_PORTS = {"http": 80, "https": 443}


@lru_cache(maxsize=256)
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ScopeRule:
    """``host`` must match the whole host name; ``path`` must match from the start of the path."""

    host: str
    scheme: Scheme = "any"
    port: int | None = None
    path: str = ""
    enabled: bool = True

    def validate(self) -> str | None:
        for label, pattern in (("host", self.host), ("path", self.path)):
            try:
                _compile(pattern)
            except re.error as exc:
                return f"Invalid {label} regex: {exc}"
        if not self.host:
            return "Host pattern is required"
        if self.port is not None and not 0 < self.port < 65536:
            return f"Invalid port: {self.port}"
        return None

    def matches(self, scheme: str, host: str, port: int, path: str) -> bool:
        if not self.enabled:
            return False
        if self.scheme != "any" and self.scheme != scheme:
            return False
        if self.port is not None and self.port != port:
            return False
        if not _compile(self.host).fullmatch(host):
            return False
        return not self.path or _compile(self.path).match(path) is not None

    @classmethod
    def for_url(cls, url: str, include_path: bool = True) -> ScopeRule:
        """Rule matching exactly the host (and optionally path prefix) of ``url``."""
        parts = urlsplit(url)
        scheme = parts.scheme if parts.scheme in _DEFAULT_PORTS else "any"
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme)
        path = ""
        folder = parts.path.rstrip("/")
        if include_path and folder:
            path = "^" + re.escape(folder) + r"(/|\?|$)"
        return cls(host=re.escape(parts.hostname or ""), scheme=scheme, port=port, path=path)

    def describe(self) -> str:
        scheme = "" if self.scheme == "any" else f"{self.scheme}://"
        port = "" if self.port is None else f":{self.port}"
        path = f"  path ~ {self.path}" if self.path else ""
        return f"{scheme}{self.host}{port}{path}"


@dataclass(frozen=True, slots=True)
class Scope:
    include: tuple[ScopeRule, ...] = ()
    exclude: tuple[ScopeRule, ...] = ()

    @property
    def is_defined(self) -> bool:
        """False when no include rule is enabled, in which case everything counts as in scope."""
        return any(rule.enabled for rule in self.include)

    def contains(self, scheme: str, host: str, port: int, path: str) -> bool:
        if self.is_defined and not any(r.matches(scheme, host, port, path) for r in self.include):
            return False
        return not any(r.matches(scheme, host, port, path) for r in self.exclude)

    def contains_url(self, url: str) -> bool:
        parts = urlsplit(url)
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 0)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        return self.contains(parts.scheme, parts.hostname or "", port, path)

    def with_include(self, rule: ScopeRule) -> Scope:
        return self if rule in self.include else replace(self, include=(*self.include, rule))

    def with_exclude(self, rule: ScopeRule) -> Scope:
        return self if rule in self.exclude else replace(self, exclude=(*self.exclude, rule))

    def to_dict(self) -> dict[str, Any]:
        return {
            "include": [asdict(rule) for rule in self.include],
            "exclude": [asdict(rule) for rule in self.exclude],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Scope:
        return cls(
            include=tuple(ScopeRule(**rule) for rule in data.get("include", [])),
            exclude=tuple(ScopeRule(**rule) for rule in data.get("exclude", [])),
        )
