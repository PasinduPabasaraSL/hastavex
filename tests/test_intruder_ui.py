import pytest

from hastavex.core.intercept import InterceptedMessage
from tests.factories import make_record, make_response
from tests.servers import echo_server

S = "\u00a7"


@pytest.fixture
def server():
    with echo_server() as url:
        yield url


def _run(qtbot, tab) -> None:
    tab.start_attack()
    qtbot.waitUntil(lambda: tab._handle is not None and tab._handle.finished, timeout=15_000)
    qtbot.waitUntil(lambda: tab.start_button.isEnabled(), timeout=5_000)


def _column(tab, name: str) -> int:
    for column in range(tab.table.columnCount()):
        if tab.table.horizontalHeaderItem(column).text() == name:
            return column
    raise AssertionError(f"no column {name}")


def test_intruder_replaces_placeholder(window):
    index = window.tabs.indexOf(window.intruder_tab)
    assert window.tabs.tabText(index) == "Intruder"


def test_positions_marking(window):
    positions = window.intruder_tab.positions
    positions.set_request("https://a.test", "GET /?id=7&q=hi HTTP/1.1\nHost: a.test\n\n")
    positions.auto_button.click()
    assert positions.position_count() == 2
    assert "2 payload position(s)" in positions.count_label.text()
    positions.clear_button.click()
    assert positions.position_count() == 0

    positions.editor.set_text(f"GET /{S} HTTP/1.1\n\n")
    positions.update_count()
    assert positions.count_label.text().startswith("Unbalanced")


def test_payloads_view_follows_attack_type(window):
    tab = window.intruder_tab
    tab.positions.set_request(
        "https://a.test", f"GET /?a={S}1{S}&b={S}2{S} HTTP/1.1\nHost: a.test\n\n"
    )
    tab.positions.attack_combo.setCurrentIndex(0)  # sniper
    assert tab.payloads.active_count() == 1
    assert "single payload set" in tab.payloads.info_label.text()

    index = tab.positions.attack_combo.findData("cluster_bomb")
    tab.positions.attack_combo.setCurrentIndex(index)
    assert tab.payloads.active_count() == 2
    assert "One payload set per position (2)" in tab.payloads.info_label.text()


def test_payload_set_editor_sources_and_preview(window):
    editor = window.intruder_tab.payloads.editors[0]
    editor.list_edit.setPlainText("admin\nroot")
    editor.prefix_edit.setText("x-")
    editor.update_preview()
    assert editor.payload_set().items() == ["x-admin", "x-root"]
    assert "2 payloads: x-admin, x-root" in editor.preview_label.text()

    editor.type_combo.setCurrentIndex(1)  # numbers
    editor.prefix_edit.clear()
    editor.num_from.setValue(1)
    editor.num_to.setValue(3)
    editor.num_step.setValue(1)
    assert editor.payload_set().items() == ["1", "2", "3"]

    editor.type_combo.setCurrentIndex(2)  # brute force
    editor.charset_edit.setText("ab")
    editor.brute_min.setValue(1)
    editor.brute_max.setValue(1)
    assert editor.payload_set().items() == ["a", "b"]

    editor.type_combo.setCurrentIndex(3)  # case variations
    editor.case_edit.setPlainText("Admin")
    assert editor.payload_set().items() == ["admin", "ADMIN", "Admin"]


def test_sniper_attack_fills_results_table(window, qtbot, server):
    tab = window.intruder_tab
    tab.positions.set_request(server, f"GET /?a={S}x{S}&b={S}y{S} HTTP/1.1\nHost: h\n\n")
    tab.positions.attack_combo.setCurrentIndex(0)  # sniper
    tab.payloads.editors[0].list_edit.setPlainText("P\nQ")
    tab.options.grep_match.setPlainText("application/json")
    tab.options.grep_extract.setText(r'"path": "(/[^"]*)"')
    _run(qtbot, tab)

    assert tab.table.rowCount() == 4
    assert "Finished: 4" in tab.status_label.text()
    status_col = _column(tab, "Status")
    assert {tab.table.item(r, status_col).text() for r in range(4)} == {"200"}
    grep_col = _column(tab, "application/json")
    assert all(tab.table.item(r, grep_col).text() == "yes" for r in range(4))
    extract_col = _column(tab, "Extract")
    extracts = sorted(tab.table.item(r, extract_col).text() for r in range(4))
    assert extracts == ["/?a=P&b=y", "/?a=Q&b=y", "/?a=x&b=P", "/?a=x&b=Q"]

    tab.table.selectRow(0)
    assert tab.request_view.text().startswith("GET /?a=")
    assert '"method": "GET"' in tab.response_view.text()


def test_validation_blocks_start(window, server):
    tab = window.intruder_tab
    tab.positions.set_request(server, "GET /no-markers HTTP/1.1\nHost: h\n\n")
    tab.start_attack()
    assert tab._handle is None
    assert "payload position" in tab.status_label.text()


def test_stop_attack(window, qtbot, server):
    tab = window.intruder_tab
    payloads = "\n".join(str(i) for i in range(40))
    tab.positions.set_request(server, f"GET /?x={S}0{S} HTTP/1.1\nHost: h\n\n")
    tab.payloads.editors[0].list_edit.setPlainText(payloads)
    tab.options.concurrency.setValue(1)
    tab.options.delay.setValue(0.05)
    tab.start_attack()
    qtbot.wait(150)
    tab.stop_attack()
    qtbot.waitUntil(lambda: tab._handle.finished, timeout=5_000)
    assert "Stopped at" in tab.status_label.text()
    assert tab.table.rowCount() < 40


def test_config_persists_across_projects(window, tmp_path):
    tab = window.intruder_tab
    tab.positions.set_request("https://keep.test", f"GET /?q={S}seed{S} HTTP/1.1\nHost: keep\n\n")
    index = tab.positions.attack_combo.findData("cluster_bomb")
    tab.positions.attack_combo.setCurrentIndex(index)
    tab.payloads.editors[0].list_edit.setPlainText("one\ntwo")
    tab.options.concurrency.setValue(7)
    tab.save()

    path = tmp_path / "intruder.hvx"
    assert window.save_project_as(path)
    window.new_project()
    assert tab.positions.editor.text() == ""

    window.open_project(path)
    assert tab.positions.target_edit.text() == "https://keep.test"
    assert tab.positions.attack_type == "cluster_bomb"
    assert tab.payloads.editors[0].list_edit.toPlainText() == "one\ntwo"
    assert tab.options.concurrency.value() == 7


def test_send_to_intruder_from_history_and_intercept(window):
    record = make_record(path="/search?q=term&page=1", response=make_response())
    window.session.record_flow(record)
    history = window.proxy_tab.history_view
    history.table.selectRow(0)
    history.send_selected_to_intruder()

    tab = window.intruder_tab
    assert window.tabs.currentWidget() is tab
    assert tab.positions.target_edit.text() == "https://example.com"
    assert tab.positions.position_count() == 2  # q and page auto-marked
    assert "to Intruder" in window.statusBar().currentMessage()

    intercept = window.proxy_tab.intercept_view
    intercept.add_message(InterceptedMessage("request", make_record(flow_id="held", path="/a?b=c")))
    intercept.send_current_to_intruder()
    assert tab.positions.position_count() == 1
    intercept.discard_all()
