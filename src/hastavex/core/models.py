from __future__ import annotations

from dataclasses import dataclass, field

Headers = list[tuple[str, str]]


def _header(headers: Headers, name: str) -> str | None:
    name = name.lower()
    for key, value in headers:
        if key.lower() == name:
            return value
    return None


def _head_bytes(start_line: str, headers: Headers) -> bytes:
    lines = [start_line, *(f"{k}: {v}" for k, v in headers)]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "surrogateescape")


@dataclass(slots=True)
class HttpRequestData:
    method: str
    scheme: str
    host: str
    port: int
    path: str
    http_version: str
    headers: Headers
    body: bytes
    """Body exactly as sent on the wire (possibly compressed)."""
    content: bytes
    """Body after Content-Encoding has been removed; equals ``body`` if not encoded."""

    @property
    def url(self) -> str:
        default_port = {"http": 80, "https": 443}.get(self.scheme)
        netloc = self.host if self.port == default_port else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}{self.path}"

    def header(self, name: str) -> str | None:
        return _header(self.headers, name)

    def raw_head(self) -> bytes:
        return _head_bytes(f"{self.method} {self.path} {self.http_version}", self.headers)


@dataclass(slots=True)
class HttpResponseData:
    status_code: int
    reason: str
    http_version: str
    headers: Headers
    body: bytes
    content: bytes

    def header(self, name: str) -> str | None:
        return _header(self.headers, name)

    @property
    def mime_type(self) -> str:
        value = self.header("content-type") or ""
        return value.split(";", 1)[0].strip().lower()

    def raw_head(self) -> bytes:
        start = f"{self.http_version} {self.status_code} {self.reason}".rstrip()
        return _head_bytes(start, self.headers)


@dataclass(slots=True)
class FlowRecord:
    id: str
    seq: int
    client: str
    timestamp_start: float
    request: HttpRequestData
    response: HttpResponseData | None = None
    timestamp_end: float | None = None
    error: str | None = None
    tags: set[str] = field(default_factory=set)

    @property
    def duration_ms(self) -> int | None:
        if self.timestamp_end is None:
            return None
        return int((self.timestamp_end - self.timestamp_start) * 1000)
