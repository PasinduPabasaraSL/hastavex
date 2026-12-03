from hastavex.ui.history_model import Column
from hastavex.ui.main_window import TOOL_TABS, MainWindow
from tests.factories import make_record, make_response


def test_main_window_has_tool_tabs(qtbot):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)

    titles = [window.tabs.tabText(i) for i in range(window.tabs.count())]
    assert titles == list(TOOL_TABS)


def test_history_updates_row_when_response_arrives(qtbot):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)
    tab = window.proxy_tab
    history = tab.history_view

    tab.bridge.on_flow(make_record())
    tab.bridge.on_flow(make_record(response=make_response(b"<h1>hi</h1>"), tags={"edited"}))

    model = history.filtered
    assert model.rowCount() == 1
    assert model.index(0, Column.STATUS).data() == "200"
    assert model.index(0, Column.MIME).data() == "text/html"
    assert model.index(0, Column.TIME).data() == "250"
    assert model.index(0, Column.FLAGS).data() == "edited"

    history.table.selectRow(0)
    assert "GET /login HTTP/1.1" in history.request_view.text()
    assert "<h1>hi</h1>" in history.response_view.text()
