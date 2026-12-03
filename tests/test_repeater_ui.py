import json

import pytest

from hastavex.core.intercept import InterceptedMessage
from hastavex.ui.repeater_tab import RepeaterPage
from tests.factories import make_record, make_response
from tests.servers import echo_server


@pytest.fixture
def server():
    with echo_server() as url:
        yield url


def _send(qtbot, page: RepeaterPage) -> None:
    page.send()
    assert page.busy
    qtbot.waitUntil(lambda: not page.busy, timeout=10_000)


def _echo(page: RepeaterPage) -> dict:
    return json.loads(page.history[page.index].result.response.content)


def test_repeater_replaces_placeholder(window):
    index = window.tabs.indexOf(window.repeater_tab)
    assert window.tabs.tabText(index) == "Repeater"
    assert window.repeater_tab.tabs.count() == 1
    assert window.repeater_tab.tabs.tabText(0) == "1"


def test_send_updates_content_length_and_records_history(window, qtbot, server):
    page = window.repeater_tab.current_page()
    page.set_request(server, "POST /first HTTP/1.1\nHost: lab.test\nContent-Length: 99\n\nhello")
    _send(qtbot, page)

    assert "Content-Length: 5" in page.request_view.text()
    assert page.status_label.text().startswith("200 OK")
    assert _echo(page)["body"] == "hello"
    assert '"path": "/first"' in page.response_view.text()

    page.request_view.set_text("GET /second HTTP/1.1\nHost: lab.test\n\n")
    _send(qtbot, page)
    assert page.history_label.text() == "2/2"
    assert not page.forward_button.isEnabled()

    page.back_button.click()
    assert page.history_label.text() == "1/2"
    assert page.request_view.text().startswith("POST /first")
    assert '"path": "/first"' in page.response_view.text()
    page.forward_button.click()
    assert page.request_view.text().startswith("GET /second")


def test_invalid_input_is_reported_without_sending(window, server):
    page = window.repeater_tab.current_page()
    page.set_request("ftp://nope", "GET / HTTP/1.1\n\n")
    page.send()
    assert not page.busy and page.status_label.text().startswith("Invalid target")

    page.set_request(server, "garbage")
    page.send()
    assert not page.busy and page.status_label.text().startswith("Invalid request")
    assert page.history == []


def test_error_and_cancel(window, qtbot, server):
    page = window.repeater_tab.current_page()
    page.set_request("http://127.0.0.1:1", "GET / HTTP/1.1\nHost: x\n\n")
    _send(qtbot, page)
    assert page.status_label.text().startswith("Error:")
    assert page.response_view.text().startswith("[Error]")

    page.set_request(server, "GET /slow HTTP/1.1\nHost: x\n\n")
    page.send()
    page.cancel_button.click()
    qtbot.waitUntil(lambda: not page.busy, timeout=5_000)
    assert page.status_label.text() == "Request cancelled"
    assert len(page.history) == 1
    assert page.send_button.isEnabled()


def test_raw_mode_and_redirect_options(window, qtbot, server):
    page = window.repeater_tab.current_page()
    page.set_request(server, "GET /redirect HTTP/1.1\nHost: x\n\n")
    page.follow_check.setChecked(True)
    _send(qtbot, page)
    assert "1 redirect followed" in page.status_label.text()

    page.follow_check.setChecked(False)
    page.raw_check.setChecked(True)
    page.request_view.set_text("GET /chunked HTTP/1.1\nHost: x\n\n")
    _send(qtbot, page)
    assert page.history[-1].result.response.content == b"hello chunked world"
    assert page.history[-1].options.raw_mode


def test_tab_management(window):
    tab = window.repeater_tab
    tab.current_page().set_request("https://a.test", "GET / HTTP/1.1\nHost: a.test\n\n")
    tab.add_page()
    assert [tab.tabs.tabText(i) for i in range(tab.tabs.count())] == ["1", "2"]

    tab.rename_page(0, "  login  ")
    tab.rename_page(1, "   ")
    copy = tab.duplicate_page(0)
    assert tab.tabs.tabText(2) == "login (copy)"
    assert copy.target_edit.text() == "https://a.test"
    assert copy.history == []

    tab.close_other_pages(2)
    assert tab.tabs.count() == 1 and tab.current_page() is copy
    tab.close_page(0)
    assert tab.tabs.count() == 0
    assert tab.add_page() is tab.current_page()
    assert tab.tabs.tabText(0) == "3"


def test_tabs_persist_with_project(window, qtbot, server, tmp_path):
    tab = window.repeater_tab
    page = tab.current_page()
    page.set_request(server, "GET /saved HTTP/1.1\nHost: x\n\n")
    page.http2_check.setChecked(True)
    _send(qtbot, page)
    tab.rename_page(0, "saved one")
    second = tab.add_page("draft")
    second.set_request("https://draft.test", "DELETE /x HTTP/1.1\nHost: draft.test\n\n")

    path = tmp_path / "repeater.hvx"
    assert window.save_project_as(path)
    window.new_project()
    assert tab.tabs.count() == 1 and tab.current_page().request_view.text() == ""

    window.open_project(path)
    assert [tab.tabs.tabText(i) for i in range(tab.tabs.count())] == ["saved one", "draft"]
    assert tab.tabs.currentIndex() == 1
    restored = tab.page(0)
    assert restored.request_view.text() == "GET /saved HTTP/1.1\nHost: x\n\n"
    assert restored.http2_check.isChecked()
    assert restored.history_label.text() == "1/1"
    assert _echo(restored)["path"] == "/saved"
    assert '"path": "/saved"' in restored.response_view.text()
    assert tab.page(1).target_edit.text() == "https://draft.test"

    tab.add_page()
    assert tab.tabs.tabText(2) == "2"


def test_edits_are_saved_after_a_delay(window, qtbot):
    page = window.repeater_tab.current_page()
    page.set_request("https://later.test", "GET / HTTP/1.1\nHost: later.test\n\n")
    qtbot.waitUntil(
        lambda: (
            window.session.get_setting("repeater_tabs", {}).get("tabs", [{}])[0].get("target")
            == "https://later.test"
        ),
        timeout=3_000,
    )


def test_send_to_repeater_from_history_and_intercept(window, qtbot):
    record = make_record(path="/api/users?id=7", response=make_response())
    window.session.record_flow(record)
    history = window.proxy_tab.history_view
    history.table.selectRow(0)
    history.send_selected_to_repeater()

    tab = window.repeater_tab
    assert tab.tabs.count() == 2 and tab.tabs.currentIndex() == 1
    page = tab.current_page()
    assert page.target_edit.text() == "https://example.com"
    assert page.request_view.text().startswith("GET /api/users?id=7 HTTP/1.1\nHost: example.com")
    assert "Repeater tab 2" in window.statusBar().currentMessage()

    window.target_tab.site_map.flows.send_to_repeater.emit(record)
    assert tab.tabs.count() == 3

    intercept = window.proxy_tab.intercept_view
    intercept.add_message(InterceptedMessage("request", make_record(flow_id="held")))
    intercept.editor.set_text("GET /edited HTTP/1.1\nHost: example.com\n\n")
    intercept.repeater_button.click()
    assert tab.current_page().request_view.text().startswith("GET /edited")
    intercept.discard_all()
    assert not intercept.repeater_button.isEnabled()
