import queue
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from hastavex.core.intercept import InterceptedMessage, InterceptSettings
from hastavex.core.models import FlowRecord
from hastavex.core.proxy import ProxyService
from hastavex.core.rawhttp import editable_text


class _Recorder:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.address: str | None = None
        self.error: str | None = None
        self.flows: dict[str, FlowRecord] = {}
        self.intercepted: queue.Queue[InterceptedMessage] = queue.Queue()

    def on_started(self, address: str) -> None:
        self.address = address
        self.started.set()

    def on_stopped(self, error: str | None) -> None:
        self.error = error
        self.stopped.set()

    def on_flow(self, record: FlowRecord) -> None:
        self.flows[record.id] = record

    def on_intercept(self, message: InterceptedMessage) -> None:
        self.intercepted.put(message)

    def next_intercept(self) -> InterceptedMessage:
        return self.intercepted.get(timeout=10)


class _Handler(BaseHTTPRequestHandler):
    def _reply(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        tag = self.headers.get("X-Hastavex", "-")
        self._reply(f"path={self.path} tag={tag}".encode())

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._reply(b"posted=" + body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def proxy(tmp_path):
    recorder = _Recorder()
    service = ProxyService(recorder, port=0, confdir=tmp_path)
    service.start()
    assert recorder.started.wait(10), recorder.error
    yield service, recorder
    service.stop()
    assert recorder.stopped.wait(5)


@pytest.fixture
def client_pool():
    with ThreadPoolExecutor(max_workers=4) as pool:
        yield pool


def _send(address: str, method: str, url: str, **kwargs) -> httpx.Response:
    with httpx.Client(proxy=f"http://{address}", timeout=10) as client:
        return client.request(method, url, **kwargs)


def test_proxy_captures_request_and_response(proxy, upstream):
    service, recorder = proxy
    resp = _send(recorder.address, "GET", f"{upstream}/test?a=1")
    assert resp.text == "path=/test?a=1 tag=-"

    [record] = recorder.flows.values()
    assert record.seq == 1
    assert record.request.method == "GET"
    assert record.request.path == "/test?a=1"
    assert record.response is not None
    assert record.response.status_code == 200
    assert record.response.mime_type == "text/plain"
    assert record.tags == set()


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


def test_intercept_edit_and_forward_request(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True))

    future = client_pool.submit(_send, recorder.address, "GET", f"{upstream}/original")
    message = recorder.next_intercept()
    assert message.phase == "request"
    assert message.record.request.path == "/original"
    assert not future.done()

    text, _ = editable_text(message.record.request.raw_head(), message.record.request.content)
    text = text.replace("GET /original", "GET /edited").replace(
        "\r\n\r\n", "\r\nX-Hastavex: hi\r\n\r\n"
    )
    service.forward(message.flow_id, text)

    assert future.result(timeout=10).text == "path=/edited tag=hi"
    record = recorder.flows[message.flow_id]
    assert record.request.path == "/edited"
    assert "edited" in record.tags


def test_intercept_edit_request_body_updates_content_length(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True))

    future = client_pool.submit(_send, recorder.address, "POST", f"{upstream}/p", content=b"a=1")
    message = recorder.next_intercept()
    text, _ = editable_text(message.record.request.raw_head(), message.record.request.content)
    service.forward(message.flow_id, text.replace("a=1", "a=1&admin=true"))

    assert future.result(timeout=10).text == "posted=a=1&admin=true"


def test_intercept_edit_keeps_crlf_body_line_endings(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True))

    future = client_pool.submit(_send, recorder.address, "POST", f"{upstream}/p", content=b"a\r\nb")
    message = recorder.next_intercept()
    text, _ = editable_text(message.record.request.raw_head(), message.record.request.content)
    qt_style_text = text.replace("\r\n", "\n")
    service.forward(message.flow_id, qt_style_text.replace("\n\na\nb", "\n\nx\nb"))

    assert future.result(timeout=10).text == "posted=x\r\nb"


def test_intercept_drop_request(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True))

    future = client_pool.submit(_send, recorder.address, "GET", f"{upstream}/drop-me")
    message = recorder.next_intercept()
    service.drop(message.flow_id)

    with pytest.raises(httpx.HTTPError):
        future.result(timeout=10)
    record = recorder.flows[message.flow_id]
    assert "dropped" in record.tags
    assert record.response is None


def test_intercept_and_edit_response(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(responses=True))

    future = client_pool.submit(_send, recorder.address, "GET", f"{upstream}/r")
    message = recorder.next_intercept()
    assert message.phase == "response"
    resp = message.record.response
    text, _ = editable_text(resp.raw_head(), resp.content)
    text = text.replace("200 OK", "418 I'm a teapot").replace("path=/r tag=-", "tampered body")
    service.forward(message.flow_id, text)

    result = future.result(timeout=10)
    assert result.status_code == 418
    assert result.text == "tampered body"
    assert result.headers["content-length"] == str(len("tampered body"))


def test_intercept_rules_skip_non_matching(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True, methods=frozenset({"POST"})))

    assert _send(recorder.address, "GET", f"{upstream}/free").status_code == 200
    assert recorder.intercepted.empty()


def test_forward_all_releases_parallel_requests(proxy, upstream, client_pool):
    service, recorder = proxy
    service.set_intercept_settings(InterceptSettings(requests=True))

    futures = [
        client_pool.submit(_send, recorder.address, "GET", f"{upstream}/n{i}") for i in range(3)
    ]
    held = {recorder.next_intercept().record.request.path for _ in futures}
    assert held == {"/n0", "/n1", "/n2"}

    service.set_intercept_settings(InterceptSettings())
    service.forward_all()
    assert sorted(f.result(timeout=10).text for f in futures) == [
        f"path=/n{i} tag=-" for i in range(3)
    ]


def test_stop_releases_intercepted_requests(tmp_path, upstream, client_pool):
    recorder = _Recorder()
    service = ProxyService(recorder, port=0, confdir=tmp_path)
    service.start()
    assert recorder.started.wait(10)
    service.set_intercept_settings(InterceptSettings(requests=True))

    future = client_pool.submit(_send, recorder.address, "GET", f"{upstream}/held")
    recorder.next_intercept()
    service.stop()
    assert recorder.stopped.wait(5)
    try:
        future.result(timeout=10)
    except httpx.HTTPError:
        pass  # forwarded or cut off by shutdown; either way the client must not hang
