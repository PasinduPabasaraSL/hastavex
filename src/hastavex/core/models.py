from __future__ import annotations

from dataclasses import dataclass, field

Headers = list[tuple[str, str]]


def _header(headers: Headers, name: str) -> str | None:
    name = name.lower()
    for key, value in headers:
        if key.lower() == name:
            return value
    return None


def build_url(scheme: str, host: str, port: int, path: str) -> str:
    default_port = {"http": 80, "https": 443}.get(scheme)
    netloc = host if port == default_port else f"{host}:{port}"
    return f"{scheme}://{netloc}{path}"


def path_extension(path: str) -> str:
    """Lower-case file extension of a URL path, ignoring query string and fragment."""
    last_segment = path.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
    _, dot, ext = last_segment.rpartition(".")
    return ext.lower() if dot else ""


def mime_of(headers: Headers) -> str:
    return (_header(headers, "content-type") or "").split(";", 1)[0].strip().lower()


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
        return build_url(self.scheme, self.host, self.port, self.path)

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
        return mime_of(self.headers)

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


@dataclass(frozen=True, slots=True)
class FlowSummary:
    """The columns shown in history lists; bodies stay in the project database."""

    id: str
    seq: int
    timestamp_start: float
    timestamp_end: float | None
    method: str
    scheme: str
    host: str
    port: int
    path: str
    status: int | None
    length: int | None
    mime: str
    error: str | None
    tags: frozenset[str] = frozenset()
    highlight: str | None = None
    comment: str = ""

    @property
    def url(self) -> str:
        return build_url(self.scheme, self.host, self.port, self.path)

    @property
    def duration_ms(self) -> int | None:
        if self.timestamp_end is None:
            return None
        return int((self.timestamp_end - self.timestamp_start) * 1000)
