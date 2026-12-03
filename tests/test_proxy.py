import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from hastavex.core.models import FlowRecord
from hastavex.core.proxy import ProxyService


class _Recorder:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.address: str | None = None
        self.error: str | None = None
        self.flows: dict[str, FlowRecord] = {}

    def on_started(self, address: str) -> None:
        self.address = address
        self.started.set()

    def on_stopped(self, error: str | None) -> None:
        self.error = error
        self.stopped.set()

    def on_flow(self, record: FlowRecord) -> None:
        self.flows[record.id] = record


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"hello hastavex"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_proxy_captures_request_and_response(tmp_path, upstream):
    recorder = _Recorder()
    service = ProxyService(recorder, port=0, confdir=tmp_path)
    service.start()
    try:
        assert recorder.started.wait(10), recorder.error

        with httpx.Client(proxy=f"http://{recorder.address}") as client:
            resp = client.get(f"{upstream}/test?a=1")
        assert resp.text == "hello hastavex"

        [record] = recorder.flows.values()
        assert record.seq == 1
        assert record.request.method == "GET"
        assert record.request.path == "/test?a=1"
        assert record.response is not None
        assert record.response.status_code == 200
        assert record.response.mime_type == "text/plain"
        assert record.response.content == b"hello hastavex"
    finally:
        service.stop()
    assert recorder.stopped.wait(5)
    assert recorder.error is None


def test_proxy_reports_port_in_use(tmp_path):
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        recorder = _Recorder()
        service = ProxyService(recorder, port=busy.getsockname()[1], confdir=tmp_path)
        service.start()
        assert recorder.stopped.wait(10)
        assert not recorder.started.is_set()
        assert recorder.error
