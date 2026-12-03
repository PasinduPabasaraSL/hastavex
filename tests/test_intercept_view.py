import pytest
from PySide6.QtWidgets import QMessageBox

from hastavex.core.intercept import InterceptedMessage
from hastavex.ui.intercept_view import InterceptView
from hastavex.ui.main_window import MainWindow
from tests.factories import make_record, make_response


class FakeController:
    def __init__(self) -> None:
        self.forwarded: list[tuple[str, str | None]] = []
        self.dropped: list[str] = []

    def forward(self, flow_id: str, edited_text: str | None = None) -> None:
        self.forwarded.append((flow_id, edited_text))

    def drop(self, flow_id: str) -> None:
        self.dropped.append(flow_id)


def _request(flow_id: str, path: str = "/login") -> InterceptedMessage:
    return InterceptedMessage("request", make_record(flow_id, path))


def _response(flow_id: str) -> InterceptedMessage:
    return InterceptedMessage("response", make_record(flow_id, response=make_response(b"secret")))


@pytest.fixture
def view(qtbot):
    controller = FakeController()
    widget = InterceptView(controller)
    qtbot.addWidget(widget)
    return widget, controller


@pytest.fixture
def warnings(monkeypatch):
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _parent, _title, text: shown.append(text))
    return shown


def test_forward_unchanged_and_edited_messages_in_order(view):
    widget, controller = view
    widget.add_message(_request("a", "/first"))
    widget.add_message(_request("b", "/second"))
    assert widget.pending_count == 2
    assert "GET /first HTTP/1.1" in widget.editor.text()
    assert "(2 queued)" in widget.info_label.text()

    widget.forward_current()
    assert controller.forwarded == [("a", None)]
    assert "GET /second HTTP/1.1" in widget.editor.text()

    widget.editor.set_text(widget.editor.text().replace("/second", "/changed"))
    widget.forward_current()
    flow_id, edited = controller.forwarded[1]
    assert flow_id == "b" and "GET /changed HTTP/1.1" in edited
    assert widget.pending_count == 0
    assert not widget.forward_button.isEnabled()


def test_invalid_edit_is_rejected_and_kept(view, warnings):
    widget, controller = view
    widget.add_message(_request("a"))
    widget.editor.set_text("garbage")

    widget.forward_current()
    assert warnings and controller.forwarded == []
    assert widget.pending_count == 1


def test_drop_and_response_editing(view):
    widget, controller = view
    widget.add_message(_request("a"))
    widget.add_message(_response("b"))

    widget.drop_current()
    assert controller.dropped == ["a"]
    assert widget.editor.text().startswith("HTTP/1.1 200 OK")
    assert "Response (200)" in widget.info_label.text()

    widget.editor.set_text(widget.editor.text().replace("secret", "public"))
    widget.forward_current()
    assert controller.forwarded[0][0] == "b" and "public" in controller.forwarded[0][1]


def test_release_phase_only_forwards_that_phase(view):
    widget, controller = view
    widget.add_message(_request("r1"))
    widget.add_message(_response("s1"))
    widget.add_message(_request("r2"))

    widget.release_phase("request")
    assert [f for f, _ in controller.forwarded] == ["r1", "r2"]
    assert widget.pending_count == 1
    assert widget.editor.text().startswith("HTTP/1.1 200 OK")


def test_forward_all_keeps_current_edit(view):
    widget, controller = view
    widget.add_message(_request("a"))
    widget.add_message(_request("b"))
    widget.editor.set_text(widget.editor.text().replace("/login", "/admin"))

    widget.forward_all()
    assert controller.forwarded[0][0] == "a" and "/admin" in controller.forwarded[0][1]
    assert controller.forwarded[1] == ("b", None)
    assert widget.pending_count == 0


def test_proxy_tab_wires_settings_and_queue(qtbot, monkeypatch):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)
    tab = window.proxy_tab
    forwarded: list[str] = []
    monkeypatch.setattr(
        tab.service, "forward", lambda flow_id, text=None: forwarded.append(flow_id)
    )

    tab.intercept_view.intercept_button.setChecked(True)
    assert tab.service.intercept_settings.requests
    assert tab.intercept_view.intercept_button.text() == "Intercept is on"

    tab.bridge.on_intercept(_request("a"))
    assert tab.inner_tabs.currentWidget() is tab.intercept_view
    assert tab.inner_tabs.tabText(0) == "Intercept (1)"

    tab.intercept_view.intercept_button.setChecked(False)
    assert not tab.service.intercept_settings.requests
    assert forwarded == ["a"]
    assert tab.inner_tabs.tabText(0) == "Intercept"

    tab.bridge.on_intercept(_request("late"))
    assert forwarded == ["a", "late"]
    assert tab.intercept_view.pending_count == 0


def test_options_apply_rules(qtbot):
    window = MainWindow(autostart_proxy=False)
    qtbot.addWidget(window)
    tab = window.proxy_tab
    options = tab.options_view

    options.host_edit.setText(r"example\.com$")
    options.methods_edit.setText("post, put")
    options.extensions_edit.setText(".js, png")
    options.apply()
    settings = tab.service.intercept_settings
    assert settings.host_regex == r"example\.com$"
    assert settings.methods == {"POST", "PUT"}
    assert settings.skip_extensions == {"js", "png"}

    options.host_edit.setText("([")
    options.apply()
    assert tab.service.intercept_settings.host_regex == r"example\.com$"
    assert "Invalid regex" in options.status_label.text()
