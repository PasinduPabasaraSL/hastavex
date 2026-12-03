import base64
import gzip
import hashlib
import json

from PySide6.QtGui import QTextCursor

from hastavex.core import jwt
from hastavex.ui.hub import hub
from tests.factories import make_record, make_response


def _choose(panel, kind: str, transform_id: str) -> None:
    combo = panel.combos[kind]
    combo.setCurrentIndex(combo.findData(transform_id))
    combo.activated.emit(combo.currentIndex())


def test_decoder_chain_updates_when_input_changes(window):
    decoder = window.decoder_tab.decoder
    decoder.set_input(b"hello world")
    _choose(decoder.panels[0], "encode", "base64-encode")
    _choose(decoder.panels[1], "encode", "url-encode")
    assert len(decoder.panels) == 3
    assert decoder.panels[1].editor.toPlainText() == "aGVsbG8gd29ybGQ="
    assert decoder.output() == b"aGVsbG8gd29ybGQ%3D"
    assert "Base64 encode" in decoder.panels[1].title_label.text()
    assert decoder.panels[0].combos["encode"].currentIndex() == 0

    decoder.panels[0].editor.setPlainText("bye")
    assert decoder.output() == b"Ynll"

    _choose(decoder.panels[0], "hash", "md5-hash")
    assert len(decoder.panels) == 2
    assert decoder.output() == hashlib.md5(b"bye").hexdigest().encode()


def test_decoder_binary_hex_view_and_errors(window):
    decoder = window.decoder_tab.decoder
    decoder.set_input(b"compress me")
    _choose(decoder.panels[0], "encode", "gzip-encode")
    gz = decoder.panels[1]
    assert gz.hex_mode and gz.editor.toPlainText().startswith("1f 8b")
    _choose(gz, "decode", "gzip-decode")
    assert not decoder.panels[2].hex_mode and decoder.output() == b"compress me"

    gz.editor.setPlainText("zz")
    assert gz.info_label.text() == "Invalid hex"
    assert decoder.output() == b"compress me"
    gz.editor.setPlainText("00 01")
    assert len(decoder.panels) == 2
    assert "Gzip decode failed" in gz.info_label.text()


def test_smart_decode_builds_the_chain(window):
    decoder = window.decoder_tab.decoder
    decoder.set_input(base64.b64encode(gzip.compress(b'{"role":"admin"}')))
    decoder.panels[0].smart_button.click()
    assert decoder.steps == ["base64-decode", "gzip-decode"]
    assert decoder.output() == b'{"role":"admin"}'

    decoder.set_input(b"nothing to see")
    decoder.panels[0].smart_button.click()
    assert decoder.panels[0].info_label.text() == "No known encoding recognised"
    assert len(decoder.panels) == 1


def test_jwt_view(window):
    view = window.decoder_tab.jwt
    token = jwt.sign({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"}, b"s3cret")
    view.set_token(token)
    assert json.loads(view.header_edit.toPlainText())["alg"] == "HS256"
    assert "Algorithm: HS256" in view.info_label.text()

    view.secret_edit.setText("s3cret")
    view.verify_button.click()
    assert view.status_label.text() == "Signature is valid for this secret"
    view.secret_edit.setText("nope")
    view.verify_button.click()
    assert "NOT" in view.status_label.text()

    view.payload_edit.setPlainText('{"sub": "admin"}')
    view.algorithm_combo.setCurrentText("HS512")
    view.secret_edit.setText("k")
    view.build_button.click()
    built = jwt.Jwt.parse(view.output_edit.toPlainText())
    assert built.payload == {"sub": "admin"} and jwt.verify_secret(built, b"k")

    view.none_button.click()
    variants = view.output_edit.toPlainText().splitlines()
    assert [jwt.Jwt.parse(v).algorithm for v in variants] == ["none", "None", "NONE", "nOnE"]

    view.payload_edit.setPlainText("[1]")
    view.build_button.click()
    assert view.status_label.text() == "Payload must be a JSON object"
    view.set_token("not.a.jwt")
    assert view.info_label.text().startswith("Not a valid JWT")


def test_send_to_decoder_routes_jwts(window):
    hub().send_to_decoder.emit(b"%41%42")
    assert window.tabs.currentWidget() is window.decoder_tab
    assert window.decoder_tab.currentWidget() is window.decoder_tab.decoder
    assert window.decoder_tab.decoder.panels[0].data == b"%41%42"

    token = jwt.build({"alg": "none"}, {"a": 1})
    hub().send_to_decoder.emit(f"Bearer {token}".encode())
    assert window.decoder_tab.currentWidget() is window.decoder_tab.jwt


def test_message_view_sends_selection(window):
    view = window.proxy_tab.history_view.request_view
    view.set_text("GET /?q=%3Cscript%3E HTTP/1.1\n")
    cursor = view.editor.textCursor()
    cursor.setPosition(8)
    cursor.setPosition(20, QTextCursor.MoveMode.KeepAnchor)
    view.editor.setTextCursor(cursor)
    view.send_to_decoder()
    assert window.decoder_tab.decoder.panels[0].data == b"%3Cscript%3E"
    view.send_to_comparer()
    assert window.comparer_tab.items[-1].label == "Request"


def test_comparer(window):
    comparer = window.comparer_tab
    assert not comparer.words_button.isEnabled()
    comparer.add_item("one", b"HTTP/1.1 200 OK\nX-Id: abc\n\nsame body")
    comparer.add_item("two", b"HTTP/1.1 200 OK\nX-Id: xyz\n\nsame body extra")
    assert (comparer.list_a.currentRow(), comparer.list_b.currentRow()) == (0, 1)

    result = comparer.compare("words")
    assert len(result.changes) == 2
    assert comparer.summary_label.text().startswith("2 differences (words)")
    assert comparer.view_a.toPlainText() == "HTTP/1.1 200 OK\nX-Id: abc\n\nsame body"
    assert comparer.view_b.toPlainText().endswith("same body extra")
    comparer.next_button.click()
    assert comparer.view_a.textCursor().position() == len("HTTP/1.1 200 OK\nX-Id: ")
    comparer.next_button.click()
    assert not comparer.next_button.isEnabled() and comparer.prev_button.isEnabled()

    comparer.add_item("binary", b"\x00\x01")
    comparer.list_a.setCurrentRow(2)
    comparer.list_b.setCurrentRow(2)
    assert comparer.compare("bytes").identical
    assert comparer.summary_label.text() == "The items are identical."
    assert comparer.view_a.toPlainText() == "··"

    comparer.remove_selected()
    assert [i.label for i in comparer.items] == ["one", "two"]
    comparer.clear_items()
    assert comparer.items == [] and comparer.view_a.toPlainText() == ""


def test_history_sends_raw_messages_to_comparer(window):
    window.session.record_flow(make_record(response=make_response(b"<html>")))
    history = window.proxy_tab.history_view
    history.table.selectRow(0)
    history.send_selected_to_comparer("response")
    history.send_selected_to_comparer("request")
    labels = [i.label for i in window.comparer_tab.items]
    assert labels == [
        "#1 response: GET https://example.com/login",
        "#1 request: GET https://example.com/login",
    ]
    assert window.comparer_tab.items[0].data.endswith(b"\r\n\r\n<html>")
    assert "Added item #2" in window.statusBar().currentMessage()
