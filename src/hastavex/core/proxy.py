"""Intercepting proxy built on mitmproxy, running on its own asyncio thread."""

from __future__ import annotations

import asyncio
import itertools
import logging
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from mitmproxy import addons, http, options
from mitmproxy.master import Master

from hastavex.core.certs import DEFAULT_CONFDIR
from hastavex.core.intercept import InterceptedMessage, InterceptSettings, Phase
from hastavex.core.models import FlowRecord, Headers, HttpRequestData, HttpResponseData
from hastavex.core.rawhttp import binary_placeholder, parse_request, parse_response

logger = logging.getLogger(__name__)

_SEQ_KEY = "hastavex.seq"
_TAG_KEYS = {"edited": "hastavex.edited", "dropped": "hastavex.dropped"}


class ProxyListener(Protocol):
    """Receives proxy events. Every method is called from the proxy thread."""

    def on_started(self, address: str) -> None: ...

    def on_stopped(self, error: str | None) -> None: ...

    def on_flow(self, record: FlowRecord) -> None: ...

    def on_intercept(self, message: InterceptedMessage) -> None: ...


def _headers(headers: http.Headers) -> Headers:
    return list(headers.items(multi=True))


def _mitm_headers(headers: Headers) -> http.Headers:
    return http.Headers([(k.encode("utf-8"), v.encode("utf-8")) for k, v in headers])


def _convert_request(req: http.Request) -> HttpRequestData:
    return HttpRequestData(
        method=req.method,
        scheme=req.scheme,
        host=req.pretty_host,
        port=req.port,
        path=req.path,
        http_version=req.http_version,
        headers=_headers(req.headers),
        body=req.raw_content or b"",
        content=req.get_content(strict=False) or b"",
    )


def _convert_response(resp: http.Response) -> HttpResponseData:
    return HttpResponseData(
        status_code=resp.status_code,
        reason=resp.reason,
        http_version=resp.http_version,
        headers=_headers(resp.headers),
        body=resp.raw_content or b"",
        content=resp.get_content(strict=False) or b"",
    )


def _snapshot(flow: http.HTTPFlow) -> FlowRecord:
    return snapshot_flow(flow, flow.metadata[_SEQ_KEY])


def snapshot_flow(flow: http.HTTPFlow, seq: int) -> FlowRecord:
    """Copy a mitmproxy flow into a standalone record that is safe to hand to other threads."""
    peer = flow.client_conn.peername
    record = FlowRecord(
        id=flow.id,
        seq=seq,
        client=f"{peer[0]}:{peer[1]}" if peer else "",
        timestamp_start=flow.request.timestamp_start,
        request=_convert_request(flow.request),
        tags={tag for tag, key in _TAG_KEYS.items() if flow.metadata.get(key)},
    )
    if flow.response is not None:
        record.response = _convert_response(flow.response)
        record.timestamp_end = flow.response.timestamp_end
    if flow.error is not None:
        record.error = flow.error.msg
        record.timestamp_end = record.timestamp_end or flow.error.timestamp
    return record


def _set_body(message: http.Message, edited: bytes, original: bytes) -> None:
    if edited == binary_placeholder(len(original)).encode():
        content = original
    elif b"\r\n" in original and b"\r\n" not in edited:
        content = edited.replace(b"\n", b"\r\n")
    else:
        content = edited
    if not content and not ({"content-length", "transfer-encoding"} & set(message.headers)):
        message.raw_content = b""
    else:
        message.content = content


def apply_request_text(req: http.Request, text: str) -> None:
    """Replace ``req`` with the edited raw text. The destination host/port are kept."""
    parsed = parse_request(text)
    original = req.get_content(strict=False) or b""
    req.method = parsed.method
    req.path = parsed.path
    req.http_version = parsed.http_version
    req.headers = _mitm_headers(parsed.headers)
    _set_body(req, parsed.body, original)


def apply_response_text(resp: http.Response, text: str) -> None:
    parsed = parse_response(text)
    original = resp.get_content(strict=False) or b""
    resp.http_version = parsed.http_version
    resp.status_code = parsed.status_code
    resp.reason = parsed.reason
    resp.headers = _mitm_headers(parsed.headers)
    _set_body(resp, parsed.body, original)


class _CaptureAddon:
    """Records flows and holds intercepted ones. All methods run on the proxy event loop."""

    def __init__(
        self,
        listener: ProxyListener,
        get_settings: Callable[[], InterceptSettings],
        on_running: Callable[[], None],
    ) -> None:
        self._listener = listener
        self._get_settings = get_settings
        self._on_running = on_running
        self._seq = itertools.count(1)
        self.pending: dict[str, http.HTTPFlow] = {}

    def running(self) -> None:
        self._on_running()

    def request(self, flow: http.HTTPFlow) -> None:
        flow.metadata[_SEQ_KEY] = next(self._seq)
        self._listener.on_flow(_snapshot(flow))
        self._maybe_intercept(flow, "request")

    def response(self, flow: http.HTTPFlow) -> None:
        if _SEQ_KEY in flow.metadata:
            self._listener.on_flow(_snapshot(flow))
            self._maybe_intercept(flow, "response")

    def error(self, flow: http.HTTPFlow) -> None:
        self.pending.pop(flow.id, None)
        if _SEQ_KEY in flow.metadata:
            self._listener.on_flow(_snapshot(flow))

    def _maybe_intercept(self, flow: http.HTTPFlow, phase: Phase) -> None:
        req = flow.request
        settings = self._get_settings()
        if not settings.should_intercept(
            phase, req.method, req.scheme, req.pretty_host, req.port, req.path
        ):
            return
        flow.intercept()
        self.pending[flow.id] = flow
        self._listener.on_intercept(InterceptedMessage(phase, _snapshot(flow)))

    def forward(self, flow_id: str, edited_text: str | None) -> None:
        flow = self.pending.pop(flow_id, None)
        if flow is None:
            return
        if edited_text is not None:
            try:
                if flow.response is None:
                    apply_request_text(flow.request, edited_text)
                else:
                    apply_response_text(flow.response, edited_text)
                flow.metadata[_TAG_KEYS["edited"]] = True
            except ValueError as exc:
                logger.warning("Forwarding flow %s unmodified, invalid edit: %s", flow_id, exc)
        flow.resume()
        self._listener.on_flow(_snapshot(flow))

    def drop(self, flow_id: str) -> None:
        flow = self.pending.pop(flow_id, None)
        if flow is None:
            return
        flow.metadata[_TAG_KEYS["dropped"]] = True
        # kill() clears `intercepted` without waking the paused hook, so resume first; the
        # proxy only checks the kill flag after this callback returns.
        flow.resume()
        if flow.killable:
            flow.kill()
        self._listener.on_flow(_snapshot(flow))

    def forward_all(self) -> None:
        for flow_id in list(self.pending):
            self.forward(flow_id, None)


class _ErrorCollector(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage().splitlines()[0])


class _HastavexMaster(Master):
    """Like mitmproxy's DumpMaster, minus terminal output and the sys.exit() on startup errors."""

    def __init__(self, opts: options.Options, capture: _CaptureAddon) -> None:
        super().__init__(opts, with_termlog=False)
        self.addons.add(*addons.default_addons())
        self.addons.add(capture)


class ProxyService:
    def __init__(
        self,
        listener: ProxyListener,
        host: str = "127.0.0.1",
        port: int = 8080,
        confdir: Path = DEFAULT_CONFDIR,
    ) -> None:
        self.listener = listener
        self.host = host
        self.port = port
        self.confdir = confdir
        self.intercept_settings = InterceptSettings()
        self._thread: threading.Thread | None = None
        self._master: _HastavexMaster | None = None
        self._addon: _CaptureAddon | None = None
        self._errors: _ErrorCollector | None = None
        self._startup_error: str | None = None
        self._stop_requested = threading.Event()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_requested.clear()
        self._startup_error = None
        self._thread = threading.Thread(
            target=self._thread_main, name="hastavex-proxy", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_requested.set()
        self.forward_all()
        if self._master is not None:
            self._master.shutdown()
        if self._thread is not None:
            self._thread.join(timeout)

    def set_intercept_settings(self, settings: InterceptSettings) -> None:
        self.intercept_settings = settings

    def forward(self, flow_id: str, edited_text: str | None = None) -> None:
        """Release an intercepted message, optionally replacing it with ``edited_text``."""
        if self._addon is not None:
            self._call_soon(self._addon.forward, flow_id, edited_text)

    def drop(self, flow_id: str) -> None:
        if self._addon is not None:
            self._call_soon(self._addon.drop, flow_id)

    def forward_all(self) -> None:
        if self._addon is not None:
            self._call_soon(self._addon.forward_all)

    def _call_soon(self, callback: Callable[..., None], *args: object) -> None:
        master = self._master
        if master is None:
            return
        try:
            master.event_loop.call_soon_threadsafe(callback, *args)
        except RuntimeError:
            pass  # event loop already closed

    def _thread_main(self) -> None:
        error: str | None = None
        try:
            asyncio.run(self._run())
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            self._master = None
            self._addon = None
            self.listener.on_stopped(error or self._startup_error)

    async def _run(self) -> None:
        self.confdir.mkdir(parents=True, exist_ok=True)
        opts = options.Options(
            listen_host=self.host,
            listen_port=self.port,
            confdir=str(self.confdir),
            ssl_insecure=True,
        )
        self._errors = _ErrorCollector()
        root_logger = logging.getLogger()
        root_logger.addHandler(self._errors)
        try:
            self._addon = _CaptureAddon(
                self.listener, lambda: self.intercept_settings, self._on_running
            )
            self._master = _HastavexMaster(opts, self._addon)
            await self._master.run()
        finally:
            root_logger.removeHandler(self._errors)

    def _on_running(self) -> None:
        assert self._master is not None and self._errors is not None
        if self._stop_requested.is_set():
            self._master.shutdown()
            return
        addrs = self._master.addons.get("proxyserver").listen_addrs()
        if not addrs:
            self._startup_error = "; ".join(self._errors.messages) or "Proxy failed to start"
            self._master.shutdown()
            return
        host, port = addrs[0][:2]
        self.listener.on_started(f"{host}:{port}")
