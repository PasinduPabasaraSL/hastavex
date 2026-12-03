import asyncio
import concurrent.futures
import json

import pytest

from hastavex.core.repeater import (
    RepeaterEngine,
    RepeaterOptions,
    RepeaterResult,
    Target,
    request_from_record,
    send_request,
    update_content_length,
)
from tests.factories import make_record
from tests.servers import RawServer, echo_server


def _send(target: str, text: str, **options) -> RepeaterResult:
    return asyncio.run(send_request(Target.parse(target), text, RepeaterOptions(**options)))


def _echo(result: RepeaterResult) -> dict:
    assert result.error is None, result.error
    return json.loads(result.response.content)


def test_target_parse():
    assert Target.parse("example.com") == Target("https", "example.com", 443)
    assert Target.parse("http://a.test:8080/ignored") == Target("http", "a.test", 8080)
    assert str(Target.parse("https://a.test:443")) == "https://a.test"
    assert Target.parse("https://a.test").url("x?y=1") == "https://a.test/x?y=1"
    for bad in ("", "ftp://a.test", "https://", "http://a.test:99999"):
        with pytest.raises(ValueError):
            Target.parse(bad)


def test_update_content_length():
    text = "POST /x HTTP/1.1\nHost: a\nContent-Length: 1\n\nhello"
    assert update_content_length(text) == "POST /x HTTP/1.1\nHost: a\nContent-Length: 5\n\nhello"
    added = update_content_length("POST /x HTTP/1.1\nHost: a\n\nhé")
    assert added.endswith("Content-Length: 3\n\nhé")
    get = "GET / HTTP/1.1\nHost: a\n\n"
    assert update_content_length(get) == get
    chunked = "POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n0\n\n"
    assert update_content_length(chunked) == chunked
    raw = update_content_length("POST / HTTP/1.1\nHost: a\n\na\nb", raw_mode=True)
    assert "Content-Length: 4" in raw
    dupes = update_content_length("POST / HTTP/1.1\ncontent-length: 9\nContent-Length: 9\n\nab")
    assert dupes == "POST / HTTP/1.1\ncontent-length: 2\n\nab"


def test_request_from_record_adds_host_for_http2():
    record = make_record(path="/api?x=1")
    record.request.http_version = "HTTP/2.0"
    record.request.headers = [("accept", "*/*")]
    target, text, http2 = request_from_record(record)
    assert target == Target("https", "example.com", 443)
    assert http2
    assert text.startswith("GET /api?x=1 HTTP/2.0\r\nHost: example.com\r\naccept: */*")


def test_sends_exactly_the_given_headers():
    with echo_server() as url:
        text = "POST /submit?a=%2e HTTP/1.1\nHost: custom.test\nX-Case: Mixed\n\nname=hasta"
        echo = _echo(_send(url, update_content_length(text)))
    assert echo["method"] == "POST"
    assert echo["path"] == "/submit?a=%2e"
    assert echo["headers"] == [
        ["Host", "custom.test"],
        ["X-Case", "Mixed"],
        ["Content-Length", "10"],
    ]
    assert echo["body"] == "name=hasta"


def test_follow_redirects_and_gzip():
    with echo_server() as url:
        plain = _send(url, "GET /redirect HTTP/1.1\nHost: x\n\n")
        followed = _send(url, "GET /redirect HTTP/1.1\nHost: x\n\n", follow_redirects=True)
        gz = _send(url, "GET /gzip HTTP/1.1\nHost: x\n\n")
    assert plain.response.status_code == 302 and plain.redirects == []
    assert followed.response.status_code == 200
    assert _echo(followed)["path"] == "/final"
    assert followed.redirects == [f"{url}/redirect"]
    assert gz.response.content == b"compressed hello"
    assert gz.response.body != gz.response.content


def test_errors_are_reported_not_raised():
    refused = _send("http://127.0.0.1:1", "GET / HTTP/1.1\nHost: x\n\n")
    assert refused.response is None and refused.error
    with echo_server() as url:
        slow = _send(url, "GET /slow HTTP/1.1\nHost: x\n\n", timeout=0.5)
        invalid = _send(url, "garbage")
    assert slow.error == "Timed out after 0.5 s"
    assert "Invalid request line" in invalid.error


def test_raw_mode_sends_bytes_verbatim_and_reports_extra_data():
    reply = (
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        b"HTTP/1.1 404 Smuggled\r\nContent-Length: 0\r\n\r\n"
    )
    server = RawServer(reply)
    try:
        text = "POST / HTTP/1.1\nHost: x\nContent-Length: 4\nTransfer-Encoding: chunked\n\n0\n\nG"
        result = _send(f"http://127.0.0.1:{server.port}", text, raw_mode=True)
    finally:
        server.close()
    assert server.received == text.replace("\n", "\r\n").encode()
    assert result.error is None
    assert (result.response.status_code, result.response.content) == (200, b"ok")
    assert result.extra.startswith(b"HTTP/1.1 404 Smuggled")


def test_raw_mode_chunked_response():
    with echo_server() as url:
        result = _send(url, "GET /chunked HTTP/1.1\nHost: x\n\n", raw_mode=True)
    assert result.response.content == b"hello chunked world"
    assert result.extra == b""


def test_result_serialisation_round_trip():
    with echo_server() as url:
        result = _send(url, "GET /gzip HTTP/1.1\nHost: x\n\n")
    restored = RepeaterResult.from_dict(json.loads(json.dumps(result.to_dict())))
    assert restored.response == result.response
    assert restored.elapsed_ms == result.elapsed_ms
    error = RepeaterResult(None, "boom", 3)
    assert RepeaterResult.from_dict(error.to_dict()) == error


def test_engine_submit_and_cancel():
    engine = RepeaterEngine()
    try:
        with echo_server() as url:
            target = Target.parse(url)
            future = engine.submit(target, "GET /ok HTTP/1.1\nHost: x\n\n", RepeaterOptions())
            assert future.result(timeout=10).response.status_code == 200

            slow = engine.submit(target, "GET /slow HTTP/1.1\nHost: x\n\n", RepeaterOptions())
            assert slow.cancel() or slow.done()
            with pytest.raises(concurrent.futures.CancelledError):
                slow.result(timeout=5)
    finally:
        engine.close()
