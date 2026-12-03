import pytest

from hastavex.core.intercept import InterceptSettings, validate_regex
from hastavex.core.rawhttp import editable_text, parse_request, parse_response


def test_parse_request_with_lf_line_endings():
    parsed = parse_request("POST /api?x=1 HTTP/1.1\nHost: a.test\nX-A:  b \n\nname=hasta\nvex")
    assert (parsed.method, parsed.path, parsed.http_version) == ("POST", "/api?x=1", "HTTP/1.1")
    assert parsed.headers == [("Host", "a.test"), ("X-A", "b")]
    assert parsed.body == b"name=hasta\nvex"


def test_parse_request_crlf_and_absolute_target():
    parsed = parse_request("GET http://a.test/p?q=1 HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert parsed.path == "/p?q=1"
    assert parsed.body == b""


def test_parse_request_without_blank_line():
    parsed = parse_request("GET / HTTP/1.1\nHost: a.test")
    assert parsed.headers == [("Host", "a.test")]
    assert parsed.body == b""


@pytest.mark.parametrize(
    "raw",
    ["", "GET /\nHost: x\n\n", "GET / FTP/1.0\n\n", "GET / HTTP/1.1\nbroken header\n\n"],
)
def test_parse_request_rejects_invalid(raw):
    with pytest.raises(ValueError):
        parse_request(raw)


def test_parse_response():
    parsed = parse_response("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nnope")
    assert (parsed.status_code, parsed.reason) == (404, "Not Found")
    assert parsed.body == b"nope"
    assert parse_response("HTTP/2.0 204\n\n").reason == ""


@pytest.mark.parametrize("raw", ["HTTP/1.1 abc OK\n\n", "200 OK\n\n", "HTTP/1.1 42 X\n\n"])
def test_parse_response_rejects_invalid(raw):
    with pytest.raises(ValueError):
        parse_response(raw)


def test_editable_text_uses_placeholder_for_binary():
    text, placeholder = editable_text(b"HTTP/1.1 200 OK\r\n\r\n", b"\x89PNG\x00\x01")
    assert placeholder is not None and text.endswith(placeholder)
    text, placeholder = editable_text(b"HTTP/1.1 200 OK\r\n\r\n", "héllo".encode())
    assert placeholder is None and text.endswith("héllo")


def test_intercept_rules():
    rules = InterceptSettings(
        requests=True, host_regex=r"example\.com$", methods=frozenset({"POST"})
    )

    def check(phase, method, host, path):
        return rules.should_intercept(phase, method, "https", host, 443, path)

    assert check("request", "POST", "api.example.com", "/login")
    assert not check("request", "GET", "api.example.com", "/login")
    assert not check("request", "POST", "example.org", "/login")
    assert not check("response", "POST", "api.example.com", "/login")
    assert not check("request", "POST", "example.com", "/app.js?v=3")
    assert validate_regex("([") is not None
    assert validate_regex(r"\.test$") is None
