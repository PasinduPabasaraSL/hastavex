"""Import and export of traffic: HAR, mitmproxy flow files and Burp Suite XML."""

from __future__ import annotations

import base64
import binascii
import json
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from hastavex import APP_NAME, __version__
from hastavex.core.models import (
    FlowRecord,
    FlowSummary,
    Headers,
    HttpRequestData,
    HttpResponseData,
    mime_of,
)
from hastavex.core.rawhttp import split_raw_bytes

ImportedFlow = tuple[FlowRecord, str]
"""A record plus its comment."""

_DEFAULT_PORTS = {"http": 80, "https": 443}


class ImportFailed(Exception):
    pass


def _new_record(
    timestamp: float,
    request: HttpRequestData,
    response: HttpResponseData | None,
    duration_ms: float | None = None,
    error: str | None = None,
) -> FlowRecord:
    return FlowRecord(
        id=uuid.uuid4().hex,
        seq=0,
        client="",
        timestamp_start=timestamp,
        request=request,
        response=response,
        timestamp_end=None if duration_ms is None else timestamp + duration_ms / 1000,
        error=error,
    )


def _split_url(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
        raise ValueError(f"Unsupported URL: {url!r}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme, parts.hostname, parts.port or _DEFAULT_PORTS[parts.scheme], path


# ---------------------------------------------------------------------------- HAR


def _har_headers(headers: Headers) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in headers]


def _har_text(content: bytes) -> dict[str, str]:
    try:
        return {"text": content.decode("utf-8")}
    except UnicodeDecodeError:
        return {"text": base64.b64encode(content).decode(), "encoding": "base64"}


def _har_entry(record: FlowRecord, summary: FlowSummary) -> dict:
    req, resp = record.request, record.response
    request = {
        "method": req.method,
        "url": req.url,
        "httpVersion": req.http_version,
        "headers": _har_headers(req.headers),
        "queryString": [
            {"name": k, "value": v}
            for k, v in parse_qsl(urlsplit(req.url).query, keep_blank_values=True)
        ],
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(req.body),
    }
    if req.content:
        text = _har_text(req.content)
        request["postData"] = {"mimeType": mime_of(req.headers), "text": text["text"]}
        if "encoding" in text:
            request["postData"]["_encoding"] = text["encoding"]

    if resp is not None:
        response = {
            "status": resp.status_code,
            "statusText": resp.reason,
            "httpVersion": resp.http_version,
            "headers": _har_headers(resp.headers),
            "cookies": [],
            "content": {"size": len(resp.content), "mimeType": resp.mime_type}
            | _har_text(resp.content),
            "redirectURL": resp.header("location") or "",
            "headersSize": -1,
            "bodySize": len(resp.body),
        }
    else:
        response = {
            "status": 0,
            "statusText": "",
            "httpVersion": "",
            "headers": [],
            "cookies": [],
            "content": {"size": 0, "mimeType": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
            "_error": record.error or "No response",
        }

    duration = record.duration_ms or 0
    entry = {
        "startedDateTime": datetime.fromtimestamp(record.timestamp_start, UTC).isoformat(),
        "time": duration,
        "request": request,
        "response": response,
        "cache": {},
        "timings": {"send": 0, "wait": duration, "receive": 0},
    }
    if summary.comment:
        entry["comment"] = summary.comment
    if summary.highlight:
        entry["_highlight"] = summary.highlight
    return entry


def export_har(items: Iterable[tuple[FlowRecord, FlowSummary]], path: Path) -> int:
    entries = [_har_entry(record, summary) for record, summary in items]
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": APP_NAME, "version": __version__},
            "entries": entries,
        }
    }
    path.write_text(json.dumps(har, indent=1), encoding="utf-8")
    return len(entries)


def _har_body(data: dict) -> bytes:
    text = data.get("text") or ""
    if data.get("encoding") == "base64" or data.get("_encoding") == "base64":
        try:
            return base64.b64decode(text)
        except binascii.Error:
            return text.encode("utf-8")
    return text.encode("utf-8")


def _har_header_list(items: list[dict]) -> Headers:
    return [(h["name"], h["value"]) for h in items if not h["name"].startswith(":")]


def import_har(path: Path) -> list[ImportedFlow]:
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))["log"]["entries"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ImportFailed(f"Not a valid HAR file: {exc}") from exc

    imported: list[ImportedFlow] = []
    for entry in entries:
        try:
            req = entry["request"]
            scheme, host, port, req_path = _split_url(req["url"])
            body = _har_body(req.get("postData") or {})
            request = HttpRequestData(
                method=req["method"],
                scheme=scheme,
                host=host,
                port=port,
                path=req_path,
                http_version=req.get("httpVersion") or "HTTP/1.1",
                headers=_har_header_list(req.get("headers", [])),
                body=body,
                content=body,
            )
            resp = entry.get("response") or {}
            response = None
            error = None
            if resp.get("status"):
                content = _har_body(resp.get("content") or {})
                response = HttpResponseData(
                    status_code=int(resp["status"]),
                    reason=resp.get("statusText", ""),
                    http_version=resp.get("httpVersion") or "HTTP/1.1",
                    headers=_har_header_list(resp.get("headers", [])),
                    body=content,
                    content=content,
                )
            else:
                error = resp.get("_error") or "No response"
            started = datetime.fromisoformat(entry["startedDateTime"]).timestamp()
        except (KeyError, ValueError, TypeError):
            continue
        record = _new_record(started, request, response, entry.get("time"), error)
        imported.append((record, entry.get("comment", "")))
    return imported


# ---------------------------------------------------------------------------- mitmproxy


def import_mitmproxy_flows(path: Path) -> list[ImportedFlow]:
    from mitmproxy import exceptions, http, io

    from hastavex.core.proxy import snapshot_flow

    imported: list[ImportedFlow] = []
    try:
        with path.open("rb") as fh:
            for flow in io.FlowReader(fh).stream():
                if isinstance(flow, http.HTTPFlow):
                    record = snapshot_flow(flow, 0)
                    record.id = uuid.uuid4().hex
                    imported.append((record, flow.comment))
    except (OSError, exceptions.FlowReadException) as exc:
        raise ImportFailed(f"Could not read mitmproxy flows: {exc}") from exc
    return imported


# ---------------------------------------------------------------------------- Burp Suite


def _burp_time(text: str | None) -> float:
    parts = (text or "").split()
    if len(parts) == 6:
        del parts[4]  # timezone name, which strptime cannot parse reliably
        try:
            return datetime.strptime(" ".join(parts), "%a %b %d %H:%M:%S %Y").timestamp()
        except ValueError:
            pass
    return time.time()


def _burp_bytes(element: ET.Element | None) -> bytes:
    if element is None or not element.text:
        return b""
    if element.get("base64") == "true":
        return base64.b64decode(element.text)
    return element.text.encode("utf-8")


def import_burp_xml(path: Path) -> list[ImportedFlow]:
    """Import items saved from Burp Suite (right-click > Save items, base64 encoded or not)."""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ImportFailed(f"Not a valid Burp XML file: {exc}") from exc
    if root.tag != "items":
        raise ImportFailed("Not a Burp Suite items export (missing <items> root)")

    imported: list[ImportedFlow] = []
    for item in root.iter("item"):
        try:
            scheme = (item.findtext("protocol") or "http").lower()
            host = item.findtext("host") or ""
            port = int(item.findtext("port") or _DEFAULT_PORTS.get(scheme, 80))
            start, headers, body, content = split_raw_bytes(_burp_bytes(item.find("request")))
            method, _, rest = start.partition(" ")
            version = rest.rsplit(" ", 1)[-1] if " " in rest else "HTTP/1.1"
            request = HttpRequestData(
                method=method or (item.findtext("method") or "GET"),
                scheme=scheme,
                host=host,
                port=port,
                path=item.findtext("path") or "/",
                http_version=version,
                headers=headers,
                body=body,
                content=content,
            )
            response = None
            raw_response = _burp_bytes(item.find("response"))
            if raw_response:
                start, headers, body, content = split_raw_bytes(raw_response)
                status_parts = start.split(" ", 2)
                response = HttpResponseData(
                    status_code=int(status_parts[1]),
                    reason=status_parts[2] if len(status_parts) == 3 else "",
                    http_version=status_parts[0],
                    headers=headers,
                    body=body,
                    content=content,
                )
        except (ValueError, IndexError, binascii.Error):
            continue
        error = None if response else "No response"
        record = _new_record(_burp_time(item.findtext("time")), request, response, error=error)
        imported.append((record, item.findtext("comment") or ""))
    return imported


IMPORTERS = {
    "har": import_har,
    "mitmproxy": import_mitmproxy_flows,
    "burp": import_burp_xml,
}
