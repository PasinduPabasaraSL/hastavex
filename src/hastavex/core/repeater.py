"""Send hand-edited HTTP requests (the engine behind the Repeater tab)."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import ssl
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
from mitmproxy.net import encoding

from hastavex.core.models import FlowRecord, Headers, HttpResponseData, build_url
from hastavex.core.rawhttp import editable_text, parse_request, split_raw_bytes

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_HEAD_BYTES = 1024 * 1024
_MAX_EXTRA_BYTES = 1024 * 1024
EXTRA_GRACE_SECONDS = 0.5
"""How long raw mode keeps listening for data sent after the first response."""


@dataclass(frozen=True, slots=True)
class Target:
    scheme: str
    host: str
    port: int

    @classmethod
    def parse(cls, text: str) -> Target:
        """Accept ``https://host:port``, ``host:port`` or ``host`` (HTTPS assumed)."""
        text = text.strip()
        if not text:
            raise ValueError("Target is empty")
        if "://" not in text:
            text = "https://" + text
        parts = urlsplit(text)
        if parts.scheme not in _DEFAULT_PORTS:
            raise ValueError(f"Unsupported protocol: {parts.scheme}")
        if not parts.hostname:
            raise ValueError("Target host is missing")
        try:
            port = parts.port or _DEFAULT_PORTS[parts.scheme]
        except ValueError as exc:
            raise ValueError(f"Invalid port in {text!r}") from exc
        return cls(parts.scheme, parts.hostname, port)

    def __str__(self) -> str:
        return build_url(self.scheme, self.host, self.port, "")

    def url(self, path: str) -> str:
        path = path if path.startswith("/") else "/" + path
        return build_url(self.scheme, self.host, self.port, path)


@dataclass(frozen=True, slots=True)
class RepeaterOptions:
    follow_redirects: bool = False
    http2: bool = False
    update_content_length: bool = True
    raw_mode: bool = False
    """Send the editor text byte-for-byte over a socket (line endings become CRLF)."""
    timeout: float = 30.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RepeaterOptions:
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass(slots=True)
class RepeaterResult:
    response: HttpResponseData | None
    error: str | None
    elapsed_ms: int
    redirects: list[str] = field(default_factory=list)
    extra: bytes = b""
    """Raw mode only: bytes that arrived after the first complete response."""

    def to_dict(self, max_body: int = 1024 * 1024) -> dict[str, Any]:
        data: dict[str, Any] = {
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "redirects": self.redirects,
            "extra": base64.b64encode(self.extra[:max_body]).decode(),
        }
        if self.response is not None:
            resp = self.response
            truncated = len(resp.content) > max_body or len(resp.body) > max_body
            data["response"] = {
                "status_code": resp.status_code,
                "reason": resp.reason,
                "http_version": resp.http_version,
                "headers": resp.headers,
                "body": base64.b64encode(resp.body[:max_body]).decode(),
                "content": None
                if resp.content == resp.body
                else base64.b64encode(resp.content[:max_body]).decode(),
                "truncated": truncated,
            }
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RepeaterResult:
        response = None
        if raw := data.get("response"):
            body = base64.b64decode(raw["body"])
            content = body if raw.get("content") is None else base64.b64decode(raw["content"])
            response = HttpResponseData(
                status_code=raw["status_code"],
                reason=raw["reason"],
                http_version=raw["http_version"],
                headers=[tuple(h) for h in raw["headers"]],
                body=body,
                content=content,
            )
        return cls(
            response=response,
            error=data.get("error"),
            elapsed_ms=data.get("elapsed_ms", 0),
            redirects=list(data.get("redirects", [])),
            extra=base64.b64decode(data.get("extra", "")),
        )


def request_from_record(record: FlowRecord) -> tuple[Target, str, bool]:
    """Target, editable request text and whether HTTP/2 was used, for a captured flow."""
    req = record.request
    target = Target(req.scheme, req.host, req.port)
    http2 = req.http_version.upper().startswith("HTTP/2")
    text, _ = editable_text(req.raw_head(), req.content)
    if req.header("host") is None:
        default_port = req.port == _DEFAULT_PORTS.get(req.scheme)
        host = req.host if default_port else f"{req.host}:{req.port}"
        start, _, rest = text.partition("\r\n")
        text = f"{start}\r\nHost: {host}\r\n{rest}"
    return target, text, http2


def _split_text(text: str) -> tuple[str, str, str]:
    """(head, separator, body) of the editor text."""
    for separator in ("\r\n\r\n", "\n\n"):
        head, found, body = text.partition(separator)
        if found:
            return head, separator, body
    return text.rstrip("\r\n"), "\n\n", ""


def _wire_body(body: str, headers: Headers, raw_mode: bool) -> bytes:
    content_type = next((v for k, v in headers if k.lower() == "content-type"), "").lower()
    if raw_mode or content_type.startswith("multipart/"):
        body = body.replace("\r\n", "\n").replace("\n", "\r\n")
    return body.encode("utf-8")


def _header_lines(head: str) -> tuple[str, list[str]]:
    lines = head.replace("\r\n", "\n").split("\n")
    return lines[0], lines[1:]


def update_content_length(text: str, raw_mode: bool = False) -> str:
    """Rewrite (or add) Content-Length so it matches the body that will be sent.

    Requests using Transfer-Encoding are left alone, as are body-less requests that have no
    Content-Length header.
    """
    head, separator, body = _split_text(text)
    start, lines = _header_lines(head)
    headers = [(n.strip(), v.strip()) for n, _, v in (line.partition(":") for line in lines) if n]
    if any(name.lower() == "transfer-encoding" for name, _ in headers):
        return text
    length = len(_wire_body(body, headers, raw_mode))
    has_header = any(name.lower() == "content-length" for name, _ in headers)
    if length == 0 and not has_header:
        return text

    new_lines, replaced = [], False
    for line in lines:
        name = line.partition(":")[0].strip().lower()
        if name == "content-length":
            if not replaced:
                new_lines.append(f"{line.partition(':')[0]}: {length}")
                replaced = True
            continue
        new_lines.append(line)
    if not replaced:
        new_lines.append(f"Content-Length: {length}")
    newline = "\r\n" if "\r\n" in head else "\n"
    return newline.join([start, *new_lines]) + separator + body


def _decode(headers: Headers, body: bytes) -> bytes:
    ce = next((v for k, v in headers if k.lower() == "content-encoding"), None)
    if not ce:
        return body
    try:
        return encoding.decode(body, ce)
    except ValueError:
        return body


async def _send_httpx(target: Target, text: str, options: RepeaterOptions) -> RepeaterResult:
    parsed = parse_request(text)
    _, _, body_text = _split_text(text)
    body = _wire_body(body_text, parsed.headers, raw_mode=False)
    request = httpx.Request(
        parsed.method, target.url(parsed.path), headers=parsed.headers, content=body or None
    )
    started = time.perf_counter()
    async with httpx.AsyncClient(
        http1=True,
        http2=options.http2,
        verify=False,
        trust_env=False,
        timeout=options.timeout,
    ) as client:
        response = await client.send(
            request, stream=True, follow_redirects=options.follow_redirects
        )
        try:
            raw = b"".join([chunk async for chunk in response.aiter_raw()])
        finally:
            await response.aclose()
    elapsed = int((time.perf_counter() - started) * 1000)
    headers = [
        (k.decode("utf-8", "replace"), v.decode("utf-8", "replace"))
        for k, v in response.headers.raw
    ]
    version = response.http_version
    data = HttpResponseData(
        status_code=response.status_code,
        reason=response.reason_phrase,
        http_version="HTTP/2.0" if version == "HTTP/2" else version,
        headers=headers,
        body=raw,
        content=_decode(headers, raw),
    )
    return RepeaterResult(data, None, elapsed, [str(r.url) for r in response.history])


async def _read_response(reader: asyncio.StreamReader, method: str) -> bytes:
    """Read exactly one final HTTP/1.x response; interim 1xx responses are skipped."""
    while True:
        head = await reader.readuntil(b"\r\n\r\n")
        start, _, header_block = head.partition(b"\r\n")
        try:
            status = int(start.split(b" ", 2)[1])
        except (IndexError, ValueError):
            raise ValueError(f"Invalid status line: {start[:100]!r}") from None
        if 100 <= status < 200 and status != 101:
            continue
        headers = {}
        for line in header_block.split(b"\r\n"):
            name, sep, value = line.partition(b":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        body = b""
        if method.upper() == "HEAD" or status in (101, 204, 304):
            pass
        elif b"chunked" in headers.get(b"transfer-encoding", b"").lower():
            while True:
                size_line = await reader.readuntil(b"\r\n")
                body += size_line
                size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
                if size == 0:
                    while (trailer := await reader.readuntil(b"\r\n")) != b"\r\n":
                        body += trailer
                    body += b"\r\n"
                    break
                body += await reader.readexactly(size + 2)
        elif b"content-length" in headers:
            body = await reader.readexactly(int(headers[b"content-length"]))
        else:
            body = await reader.read()
        return head + body


async def _read_extra(reader: asyncio.StreamReader) -> bytes:
    extra = b""
    while len(extra) < _MAX_EXTRA_BYTES:
        try:
            chunk = await asyncio.wait_for(reader.read(65536), EXTRA_GRACE_SECONDS)
        except TimeoutError:
            break
        if not chunk:
            break
        extra += chunk
    return extra


async def _send_raw(target: Target, text: str) -> RepeaterResult:
    payload = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    method = text.split(" ", 1)[0]
    context = None
    if target.scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
    started = time.perf_counter()
    reader, writer = await asyncio.open_connection(
        target.host,
        target.port,
        ssl=context,
        server_hostname=target.host if context else None,
        limit=_MAX_HEAD_BYTES,
    )
    try:
        writer.write(payload)
        await writer.drain()
        raw = await _read_response(reader, method)
        elapsed = int((time.perf_counter() - started) * 1000)
        extra = await _read_extra(reader)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass
    start, headers, body, content = split_raw_bytes(raw)
    version, _, rest = start.partition(" ")
    code, _, reason = rest.partition(" ")
    response = HttpResponseData(int(code), reason, version, headers, body, content)
    return RepeaterResult(response, None, elapsed, extra=extra)


async def send_request(target: Target, text: str, options: RepeaterOptions) -> RepeaterResult:
    """Send ``text`` to ``target``. Errors are reported in the result, never raised."""
    started = time.perf_counter()
    try:
        async with asyncio.timeout(options.timeout):
            if options.raw_mode:
                return await _send_raw(target, text)
            return await _send_httpx(target, text, options)
    except TimeoutError:
        error = f"Timed out after {options.timeout:g} s"
    except (httpx.HTTPError, OSError, ssl.SSLError, ValueError, asyncio.IncompleteReadError) as exc:
        error = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    except asyncio.LimitOverrunError:
        error = "Response headers too large"
    return RepeaterResult(None, error, int((time.perf_counter() - started) * 1000))


class RepeaterEngine:
    """Runs sends on a private event loop thread; results come back as futures."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None:
                self._loop = asyncio.new_event_loop()
                self._thread = threading.Thread(
                    target=self._loop.run_forever, name="hastavex-repeater", daemon=True
                )
                self._thread.start()
            return self._loop

    def submit(
        self, target: Target, text: str, options: RepeaterOptions
    ) -> concurrent.futures.Future[RepeaterResult]:
        """Cancelling the returned future aborts the request."""
        return asyncio.run_coroutine_threadsafe(
            send_request(target, text, options), self._ensure_loop()
        )

    def close(self) -> None:
        with self._lock:
            loop, thread = self._loop, self._thread
            self._loop = self._thread = None
        if loop is None:
            return

        def shutdown() -> None:
            for task in asyncio.all_tasks(loop):
                task.cancel()
            loop.stop()

        loop.call_soon_threadsafe(shutdown)
        if thread is not None:
            thread.join(5)
        loop.close()
