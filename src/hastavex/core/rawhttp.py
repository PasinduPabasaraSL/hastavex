"""Convert HTTP messages to editable text and parse edited text back."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from mitmproxy.net import encoding

from hastavex.core.models import Headers


def binary_placeholder(size: int) -> str:
    return f"[binary body: {size} bytes - not editable, leave this line to keep it unchanged]"


def editable_text(head: bytes, content: bytes) -> tuple[str, str | None]:
    """Render a message for editing.

    Returns the text and, if the body is not valid UTF-8 text, the placeholder that stands in
    for it. Leaving the placeholder untouched keeps the original body.
    """
    text = head.decode("utf-8", "replace")
    if not content:
        return text, None
    try:
        if b"\x00" in content:
            raise UnicodeDecodeError("utf-8", content, 0, 1, "NUL byte")
        return text + content.decode("utf-8"), None
    except UnicodeDecodeError:
        placeholder = binary_placeholder(len(content))
        return text + placeholder, placeholder


def _split(raw: str) -> tuple[str, Headers, bytes]:
    crlf = raw.find("\r\n\r\n")
    lf = raw.find("\n\n")
    if crlf != -1 and (lf == -1 or crlf < lf):
        head, body = raw[:crlf], raw[crlf + 4 :]
    elif lf != -1:
        head, body = raw[:lf], raw[lf + 2 :]
    else:
        head, body = raw.rstrip("\r\n"), ""

    lines = head.replace("\r\n", "\n").split("\n")
    start_line = lines[0].strip()
    if not start_line:
        raise ValueError("Missing start line")

    headers: Headers = []
    for number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip() or name != name.strip():
            raise ValueError(f"Invalid header on line {number}: {line!r}")
        headers.append((name, value.strip()))
    return start_line, headers, body.encode("utf-8")


def _dechunk(body: bytes) -> bytes:
    out, pos = bytearray(), 0
    while True:
        line_end = body.find(b"\r\n", pos)
        if line_end == -1:
            raise ValueError("Truncated chunked body")
        size = int(body[pos:line_end].split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            return bytes(out)
        start = line_end + 2
        out += body[start : start + size]
        pos = start + size + 2


def split_raw_bytes(raw: bytes) -> tuple[str, Headers, bytes, bytes]:
    """Split a raw HTTP message from the wire.

    Returns the start line, headers, the body as stored (de-chunked) and the body with any
    Content-Encoding removed.
    """
    crlf, lf = raw.find(b"\r\n\r\n"), raw.find(b"\n\n")
    if crlf != -1 and (lf == -1 or crlf < lf):
        head, body = raw[:crlf], raw[crlf + 4 :]
    elif lf != -1:
        head, body = raw[:lf], raw[lf + 2 :]
    else:
        head, body = raw, b""
    lines = head.decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
    headers: Headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip():
            headers.append((name.strip(), value.strip()))

    header_map = {k.lower(): v for k, v in headers}
    if "chunked" in header_map.get("transfer-encoding", "").lower():
        try:
            body = _dechunk(body)
        except ValueError:
            pass
    content = body
    if ce := header_map.get("content-encoding"):
        try:
            content = encoding.decode(body, ce)
        except ValueError:
            pass
    return lines[0].strip(), headers, body, content


@dataclass(slots=True)
class ParsedRequest:
    method: str
    target: str
    http_version: str
    headers: Headers
    body: bytes

    @property
    def path(self) -> str:
        """Request target in origin form, even if absolute-form was typed."""
        if self.target.startswith(("http://", "https://")):
            parts = urlsplit(self.target)
            path = parts.path or "/"
            return f"{path}?{parts.query}" if parts.query else path
        return self.target


@dataclass(slots=True)
class ParsedResponse:
    http_version: str
    status_code: int
    reason: str
    headers: Headers
    body: bytes


def parse_request(raw: str) -> ParsedRequest:
    start, headers, body = _split(raw)
    parts = start.split()
    if len(parts) != 3:
        raise ValueError(f"Invalid request line: {start!r} (expected 'METHOD /path HTTP/x')")
    method, target, version = parts
    if not version.upper().startswith("HTTP/"):
        raise ValueError(f"Invalid HTTP version: {version!r}")
    return ParsedRequest(method, target, version, headers, body)


def parse_response(raw: str) -> ParsedResponse:
    start, headers, body = _split(raw)
    parts = start.split(" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        raise ValueError(f"Invalid status line: {start!r} (expected 'HTTP/x CODE Reason')")
    try:
        status = int(parts[1])
    except ValueError:
        raise ValueError(f"Invalid status code: {parts[1]!r}") from None
    if not 100 <= status <= 999:
        raise ValueError(f"Status code out of range: {status}")
    return ParsedResponse(parts[0], status, parts[2] if len(parts) == 3 else "", headers, body)
