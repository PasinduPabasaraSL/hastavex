from hastavex.core.models import FlowRecord, HttpRequestData, HttpResponseData


def make_response(body: bytes = b"ok", status: int = 200) -> HttpResponseData:
    return HttpResponseData(
        status_code=status,
        reason="OK",
        http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")],
        body=body,
        content=body,
    )


def make_record(
    flow_id: str = "flow-1",
    path: str = "/login",
    response: HttpResponseData | None = None,
    tags: set[str] | None = None,
    host: str = "example.com",
    scheme: str = "https",
) -> FlowRecord:
    request = HttpRequestData(
        method="GET",
        scheme=scheme,
        host=host,
        port=443 if scheme == "https" else 80,
        path=path,
        http_version="HTTP/1.1",
        headers=[("Host", host)],
        body=b"",
        content=b"",
    )
    return FlowRecord(
        id=flow_id,
        seq=1,
        client="127.0.0.1:5555",
        timestamp_start=1000.0,
        request=request,
        response=response,
        timestamp_end=1000.25 if response else None,
        tags=tags or set(),
    )
