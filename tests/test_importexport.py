import base64
import gzip
import json

import pytest
from mitmproxy import io
from mitmproxy.test import tflow

from hastavex.core.importexport import (
    ImportFailed,
    export_har,
    import_burp_xml,
    import_har,
    import_mitmproxy_flows,
)
from hastavex.core.models import FlowSummary
from hastavex.core.storage import ProjectStore
from tests.factories import make_record, make_response


def test_har_round_trip(tmp_path):
    store = ProjectStore.create(tmp_path / "p.hvx")
    store.upsert(make_record("a", path="/search?q=1&x=", response=make_response(b"<b>hi</b>")))
    store.upsert(make_record("b", response=make_response(b"\x89PNG\x00\x01")))
    store.upsert(make_record("c"))
    store.annotate(["a"], comment="check this", highlight="red")

    har_path = tmp_path / "out.har"
    assert export_har(store.records(), har_path) == 3
    har = json.loads(har_path.read_text())
    first = har["log"]["entries"][0]
    assert first["request"]["queryString"] == [
        {"name": "q", "value": "1"},
        {"name": "x", "value": ""},
    ]
    assert first["comment"] == "check this"
    assert har["log"]["entries"][1]["response"]["content"]["encoding"] == "base64"
    assert har["log"]["entries"][2]["response"]["status"] == 0

    imported = import_har(har_path)
    assert len(imported) == 3
    record, comment = imported[0]
    assert comment == "check this"
    assert record.request.url == "https://example.com/search?q=1&x="
    assert record.response.content == b"<b>hi</b>"
    assert imported[1][0].response.content == b"\x89PNG\x00\x01"
    assert imported[2][0].response is None and imported[2][0].error
    store.close()


def test_import_har_rejects_garbage(tmp_path):
    bad = tmp_path / "bad.har"
    bad.write_text("{not json")
    with pytest.raises(ImportFailed):
        import_har(bad)


def test_import_mitmproxy_flows(tmp_path):
    path = tmp_path / "flows.mitm"
    flow = tflow.tflow(resp=True)
    flow.comment = "from mitmproxy"
    with path.open("wb") as fh:
        io.FlowWriter(fh).add(flow)

    [(record, comment)] = import_mitmproxy_flows(path)
    assert comment == "from mitmproxy"
    assert record.request.method == "GET"
    assert record.response.status_code == 200
    assert record.id != flow.id


BURP_XML = """<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items burpVersion CDATA "">
]>
<items burpVersion="2025.1">
  <item>
    <time>Thu Dec 03 12:00:00 IST 2026</time>
    <url><![CDATA[https://shop.test/cart?id=1]]></url>
    <host ip="10.0.0.1">shop.test</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[POST]]></method>
    <path><![CDATA[/cart?id=1]]></path>
    <request base64="true"><![CDATA[{request}]]></request>
    <status>200</status>
    <response base64="true"><![CDATA[{response}]]></response>
    <comment>burp note</comment>
  </item>
  <item>
    <url><![CDATA[http://shop.test/none]]></url>
    <host>shop.test</host><port>80</port><protocol>http</protocol>
    <path>/none</path>
    <request base64="false"><![CDATA[GET /none HTTP/1.1
Host: shop.test

]]></request>
    <response base64="false"></response>
  </item>
</items>
"""


def test_import_burp_xml(tmp_path):
    raw_request = b"POST /cart?id=1 HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5\r\n\r\nqty=2"
    body = gzip.compress(b'{"ok":true}')
    chunked = hex(len(body))[2:].encode() + b"\r\n" + body + b"\r\n0\r\n\r\n"
    raw_response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n" + chunked
    )
    path = tmp_path / "items.xml"
    path.write_text(
        BURP_XML.format(
            request=base64.b64encode(raw_request).decode(),
            response=base64.b64encode(raw_response).decode(),
        )
    )

    (record, comment), (second, _) = import_burp_xml(path)
    assert comment == "burp note"
    assert record.request.url == "https://shop.test/cart?id=1"
    assert record.request.method == "POST"
    assert record.request.content == b"qty=2"
    assert record.response.status_code == 200
    assert record.response.mime_type == "application/json"
    assert record.response.content == b'{"ok":true}'
    assert second.request.url == "http://shop.test/none"
    assert second.response is None


def test_import_burp_rejects_other_xml(tmp_path):
    path = tmp_path / "x.xml"
    path.write_text("<root/>")
    with pytest.raises(ImportFailed):
        import_burp_xml(path)


def test_records_iterator_returns_summaries(tmp_path):
    store = ProjectStore.create(tmp_path / "p.hvx")
    store.upsert(make_record("a"))
    [(record, summary)] = list(store.records())
    assert record.id == summary.id == "a"
    assert isinstance(summary, FlowSummary)
    store.close()
