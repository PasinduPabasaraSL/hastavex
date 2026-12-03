from hastavex.core.models import FlowRecord, HttpRequestData, HttpResponseData
from hastavex.ui.history_model import Column
from hastavex.ui.main_window import TOOL_TABS, MainWindow


def _record(response: HttpResponseData | None = None) -> FlowRecord:
    request = HttpRequestData(
        method="GET",
        scheme="https",
        host="example.com",
        port=443,
        path="/login",
        http_version="HTTP/1.1",
        headers=[("Host", "example.com")],
        body=b"",
        content=b"",
    )
    return FlowRecord(
        id="flow-1",
        seq=1,
        client="127.0.0.1:5555",
        timestamp_start=1000.0,
        request=request,
        response=response,
        timestamp_end=1000.25 if response else None,
    )


def test_main_window_has_tool_tabs(qtbot):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)

    titles = [window.tabs.tabText(i) for i in range(window.tabs.count())]
    assert titles == list(TOOL_TABS)


def test_history_updates_row_when_response_arrives(qtbot):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)
    tab = window.proxy_tab

    tab.bridge.on_flow(_record())
    response = HttpResponseData(
        status_code=200,
        reason="OK",
        http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")],
        body=b"<h1>hi</h1>",
        content=b"<h1>hi</h1>",
    )
    tab.bridge.on_flow(_record(response))

    model = tab.filtered
    assert model.rowCount() == 1
    assert model.index(0, Column.STATUS).data() == "200"
    assert model.index(0, Column.MIME).data() == "text/html"
    assert model.index(0, Column.TIME).data() == "250"

    tab.table.selectRow(0)
    assert "GET /login HTTP/1.1" in tab.request_view.text()
    assert "<h1>hi</h1>" in tab.response_view.text()
