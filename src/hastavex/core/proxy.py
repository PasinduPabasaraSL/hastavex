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
from hastavex.core.models import FlowRecord, Headers, HttpRequestData, HttpResponseData

_SEQ_KEY = "hastavex.seq"


class ProxyListener(Protocol):
    """Receives proxy events. Every method is called from the proxy thread."""

    def on_started(self, address: str) -> None: ...

    def on_stopped(self, error: str | None) -> None: ...

    def on_flow(self, record: FlowRecord) -> None: ...


def _headers(headers: http.Headers) -> Headers:
    return list(headers.items(multi=True))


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
    """Copy a live mitmproxy flow into a standalone record that is safe to hand to other threads."""
    peer = flow.client_conn.peername
    record = FlowRecord(
        id=flow.id,
        seq=flow.metadata[_SEQ_KEY],
        client=f"{peer[0]}:{peer[1]}" if peer else "",
        timestamp_start=flow.request.timestamp_start,
        request=_convert_request(flow.request),
    )
    if flow.response is not None:
        record.response = _convert_response(flow.response)
        record.timestamp_end = flow.response.timestamp_end
    if flow.error is not None:
        record.error = flow.error.msg
        record.timestamp_end = record.timestamp_end or flow.error.timestamp
    return record


class _CaptureAddon:
    def __init__(self, listener: ProxyListener, on_running: Callable[[], None]) -> None:
        self._listener = listener
        self._on_running = on_running
        self._seq = itertools.count(1)

    def running(self) -> None:
        self._on_running()

    def request(self, flow: http.HTTPFlow) -> None:
        flow.metadata[_SEQ_KEY] = next(self._seq)
        self._listener.on_flow(_snapshot(flow))

    def response(self, flow: http.HTTPFlow) -> None:
        if _SEQ_KEY in flow.metadata:
            self._listener.on_flow(_snapshot(flow))

    def error(self, flow: http.HTTPFlow) -> None:
        if _SEQ_KEY in flow.metadata:
            self._listener.on_flow(_snapshot(flow))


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
        self._thread: threading.Thread | None = None
        self._master: _HastavexMaster | None = None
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
        if self._master is not None:
            self._master.shutdown()
        if self._thread is not None:
            self._thread.join(timeout)

    def _thread_main(self) -> None:
        error: str | None = None
        try:
            asyncio.run(self._run())
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            self._master = None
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
            self._master = _HastavexMaster(opts, _CaptureAddon(self.listener, self._on_running))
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
