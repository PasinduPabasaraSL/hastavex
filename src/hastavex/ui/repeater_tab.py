import concurrent.futures
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QObject, QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSplitter,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.models import FlowRecord
from hastavex.core.rawhttp import parse_request
from hastavex.core.repeater import (
    RepeaterEngine,
    RepeaterOptions,
    RepeaterResult,
    Target,
    request_from_record,
    update_content_length,
)
from hastavex.ui.session import Session
from hastavex.ui.widgets.message_view import MessageView, render_message

TABS_SETTING = "repeater_tabs"
MAX_HISTORY = 50
SAVED_HISTORY = 10
SAVED_BODY_BYTES = 256 * 1024
_SAVE_DELAY_MS = 1000
_ERROR_STYLE = "color: #d9534f;"


@dataclass(frozen=True, slots=True)
class _Entry:
    """One send: what went out and what came back."""

    target: str
    text: str
    options: RepeaterOptions
    result: RepeaterResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "text": self.text,
            "options": self.options.to_dict(),
            "result": self.result.to_dict(max_body=SAVED_BODY_BYTES),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "_Entry":
        return cls(
            data["target"],
            data["text"],
            RepeaterOptions.from_dict(data.get("options", {})),
            RepeaterResult.from_dict(data["result"]),
        )


class _ResultBridge(QObject):
    """Carries finished futures from the engine thread to the GUI thread."""

    finished = Signal(object)


def describe_result(result: RepeaterResult) -> str:
    if result.response is None:
        return f"Error: {result.error}  ·  {result.elapsed_ms:,} ms"
    resp = result.response
    parts = [
        f"{resp.status_code} {resp.reason}".strip(),
        f"{len(resp.body):,} bytes",
        f"{result.elapsed_ms:,} ms",
    ]
    if result.redirects:
        count = len(result.redirects)
        parts.append(f"{count} redirect{'s' if count > 1 else ''} followed")
    if result.extra:
        parts.append(f"{len(result.extra):,} extra bytes after the response")
    return "  ·  ".join(parts)


def render_result(result: RepeaterResult) -> str:
    if result.response is None:
        return f"[Error] {result.error}"
    text = render_message(result.response.raw_head(), result.response.content)
    if result.extra:
        text += (
            f"\n\n[--- {len(result.extra)} more bytes arrived after this response ---]\n"
            + result.extra.decode("utf-8", "replace")
        )
    return text


class RepeaterPage(QWidget):
    """One Repeater tab: edit a request, send it, and browse earlier sends."""

    changed = Signal()
    send_requested = Signal()

    def __init__(self, engine: RepeaterEngine, bridge: _ResultBridge, parent=None) -> None:
        super().__init__(parent)
        self._engine = engine
        self._bridge = bridge
        self._future: concurrent.futures.Future | None = None
        self._pending: tuple[str, str, RepeaterOptions] | None = None
        self.history: list[_Entry] = []
        self.index = -1

        self.send_button = QPushButton("Send")
        self.send_button.setToolTip("Send the request (Ctrl+Enter)")
        self.cancel_button = QPushButton("Cancel")
        self.back_button = QToolButton(text="<")
        self.back_button.setToolTip("Previous request in this tab")
        self.forward_button = QToolButton(text=">")
        self.forward_button.setToolTip("Next request in this tab")
        self.history_label = QLabel()
        self.target_edit = QLineEdit(placeholderText="https://example.com")
        self.target_edit.setToolTip("Where to send the request (scheme://host:port)")
        self.follow_check = QCheckBox("Follow redirects")
        self.http2_check = QCheckBox("HTTP/2")
        self.http2_check.setToolTip("Negotiate HTTP/2 with HTTPS targets (falls back to HTTP/1.1)")
        self.length_check = QCheckBox("Update Content-Length", checked=True)
        self.raw_check = QCheckBox("Raw mode")
        self.raw_check.setToolTip(
            "Send the text byte-for-byte over a socket (HTTP/1.x only). Useful for malformed "
            "requests and request smuggling tests; shows any bytes sent after the response."
        )

        toolbar = QHBoxLayout()
        for widget in (
            self.send_button,
            self.cancel_button,
            self.back_button,
            self.history_label,
            self.forward_button,
            QLabel("Target:"),
        ):
            toolbar.addWidget(widget)
        toolbar.addWidget(self.target_edit, 1)
        for widget in (self.follow_check, self.http2_check, self.length_check, self.raw_check):
            toolbar.addWidget(widget)

        self.request_view = MessageView("Request", editable=True)
        self.response_view = MessageView("Response")
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.request_view)
        splitter.addWidget(self.response_view)
        self.status_label = QLabel()
        self.status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        layout = QVBoxLayout(self)
        layout.addLayout(toolbar)
        layout.addWidget(splitter, 1)
        layout.addWidget(self.status_label)

        self.send_button.clicked.connect(self.send)
        self.cancel_button.clicked.connect(self.cancel)
        self.back_button.clicked.connect(lambda: self.show_entry(self.index - 1))
        self.forward_button.clicked.connect(lambda: self.show_entry(self.index + 1))
        for keys in ("Ctrl+Return", "Ctrl+Enter"):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self.send)
        self.request_view.editor.textChanged.connect(self.changed)
        self.target_edit.textChanged.connect(self.changed)
        for check in (self.follow_check, self.http2_check, self.length_check, self.raw_check):
            check.toggled.connect(self.changed)
        self._refresh()

    # ------------------------------------------------------------------ state

    @property
    def busy(self) -> bool:
        return self._future is not None

    def options(self) -> RepeaterOptions:
        return RepeaterOptions(
            follow_redirects=self.follow_check.isChecked(),
            http2=self.http2_check.isChecked(),
            update_content_length=self.length_check.isChecked(),
            raw_mode=self.raw_check.isChecked(),
        )

    def set_options(self, options: RepeaterOptions) -> None:
        self.follow_check.setChecked(options.follow_redirects)
        self.http2_check.setChecked(options.http2)
        self.length_check.setChecked(options.update_content_length)
        self.raw_check.setChecked(options.raw_mode)

    def set_request(self, target: str, text: str) -> None:
        self.target_edit.setText(target)
        self.request_view.set_text(text)

    def to_dict(self) -> dict[str, Any]:
        history = self.history[-SAVED_HISTORY:]
        dropped = len(self.history) - len(history)
        return {
            "target": self.target_edit.text(),
            "request": self.request_view.text(),
            "options": self.options().to_dict(),
            "history": [entry.to_dict() for entry in history],
            "index": max(-1, self.index - dropped),
        }

    def load_dict(self, data: dict[str, Any]) -> None:
        self.set_options(RepeaterOptions.from_dict(data.get("options", {})))
        self.history = [_Entry.from_dict(e) for e in data.get("history", [])]
        self.index = min(data.get("index", len(self.history) - 1), len(self.history) - 1)
        if 0 <= self.index:
            self._show_result(self.history[self.index].result)
        self.set_request(data.get("target", ""), data.get("request", ""))
        self._refresh()

    # ------------------------------------------------------------------ sending

    def send(self) -> None:
        if self.busy:
            return
        self._set_status("")
        try:
            target = Target.parse(self.target_edit.text())
        except ValueError as exc:
            self._set_status(f"Invalid target: {exc}", error=True)
            self.target_edit.setFocus()
            return
        options = self.options()
        text = self.request_view.text()
        if options.update_content_length:
            updated = update_content_length(text, options.raw_mode)
            if updated != text:
                self._replace_text(updated)
                text = updated
        if not options.raw_mode:
            try:
                parse_request(text)
            except ValueError as exc:
                self._set_status(f"Invalid request: {exc}", error=True)
                return
        self._pending = (str(target), text, options)
        future = self._engine.submit(target, text, options)
        self._future = future
        future.add_done_callback(self._emit_finished)
        self.send_requested.emit()
        self._set_status(f"Sending to {target}...")
        self._refresh()

    def _emit_finished(self, future: concurrent.futures.Future) -> None:
        try:
            self._bridge.finished.emit(future)
        except RuntimeError:
            pass  # the window was destroyed before the request finished

    def handle_finished(self, future: concurrent.futures.Future) -> bool:
        """Show the result of ``future`` if it belongs to this page."""
        if future is not self._future or self._pending is None:
            return False
        target, text, options = self._pending
        self._future = self._pending = None
        if future.cancelled():
            self._set_status("Request cancelled")
        else:
            entry = _Entry(target, text, options, future.result())
            self.history.append(entry)
            del self.history[:-MAX_HISTORY]
            self.index = len(self.history) - 1
            self._show_result(entry.result)
            self.changed.emit()
        self._refresh()
        return True

    def cancel(self) -> None:
        if self._future is not None and not self._future.cancel():
            self._future = self._pending = None
            self._set_status("Request cancelled")
        self._refresh()

    # ------------------------------------------------------------------ history

    def show_entry(self, index: int) -> None:
        if not 0 <= index < len(self.history):
            return
        self.index = index
        entry = self.history[index]
        self.set_options(entry.options)
        self.set_request(entry.target, entry.text)
        self._show_result(entry.result)
        self._refresh()
        self.changed.emit()

    def _show_result(self, result: RepeaterResult) -> None:
        self.response_view.set_text(render_result(result))
        self._set_status(describe_result(result), error=result.response is None)

    # ------------------------------------------------------------------ helpers

    def _replace_text(self, text: str) -> None:
        """Replace the request text as one undoable edit, keeping the cursor roughly in place."""
        editor = self.request_view.editor
        position = editor.textCursor().position()
        cursor = QTextCursor(editor.document())
        cursor.beginEditBlock()
        cursor.select(QTextCursor.SelectionType.Document)
        cursor.insertText(text)
        cursor.endEditBlock()
        cursor.setPosition(min(position, len(editor.toPlainText())))
        editor.setTextCursor(cursor)

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(_ERROR_STYLE if error else "")

    def _refresh(self) -> None:
        self.send_button.setEnabled(not self.busy)
        self.cancel_button.setEnabled(self.busy)
        self.back_button.setEnabled(self.index > 0)
        self.forward_button.setEnabled(0 <= self.index < len(self.history) - 1)
        self.history_label.setText(f"{self.index + 1}/{len(self.history)}" if self.history else "")


class RepeaterTab(QWidget):
    """Tabs of hand-edited requests. Tabs and their history are saved in the project."""

    def __init__(self, session: Session, engine: RepeaterEngine | None = None, parent=None):
        super().__init__(parent)
        self.session = session
        self.engine = engine or RepeaterEngine()
        self._bridge = _ResultBridge(self)
        self._bridge.finished.connect(self._on_finished)
        self._next_number = 1
        self._loading = False

        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setDocumentMode(True)
        self.new_tab_button = QToolButton(text="+")
        self.new_tab_button.setToolTip("New Repeater tab")
        self.tabs.setCornerWidget(self.new_tab_button, Qt.Corner.TopRightCorner)
        tab_bar = self.tabs.tabBar()
        tab_bar.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tabs)

        self._save_timer = QTimer(self, singleShot=True, interval=_SAVE_DELAY_MS)
        self._save_timer.timeout.connect(self.save)
        self.new_tab_button.clicked.connect(lambda: self.add_page())
        self.tabs.tabCloseRequested.connect(self.close_page)
        self.tabs.tabBarDoubleClicked.connect(self._prompt_rename)
        self.tabs.currentChanged.connect(self._schedule_save)
        tab_bar.tabMoved.connect(self._schedule_save)
        tab_bar.customContextMenuRequested.connect(self._show_tab_menu)
        session.persist_requested.connect(self.save)
        session.project_opened.connect(self.load)
        self.load()

    # ------------------------------------------------------------------ pages

    def pages(self) -> list[RepeaterPage]:
        return [self.tabs.widget(i) for i in range(self.tabs.count())]

    def page(self, index: int) -> RepeaterPage:
        return self.tabs.widget(index)

    def current_page(self) -> RepeaterPage | None:
        return self.tabs.currentWidget()

    def add_page(self, name: str | None = None, data: dict[str, Any] | None = None) -> RepeaterPage:
        page = RepeaterPage(self.engine, self._bridge)
        if data:
            page.load_dict(data)
        if name is None:
            name = str(self._next_number)
            self._next_number += 1
        self.tabs.setCurrentIndex(self.tabs.addTab(page, name))
        page.changed.connect(self._schedule_save)
        self._schedule_save()
        return page

    def open_record(self, record: FlowRecord, text: str | None = None) -> RepeaterPage:
        """New tab holding the request of ``record`` (or ``text``, e.g. an intercepted edit)."""
        target, record_text, http2 = request_from_record(record)
        page = self.add_page()
        page.set_options(RepeaterOptions(http2=http2))
        page.set_request(str(target), text if text is not None else record_text)
        return page

    def rename_page(self, index: int, name: str) -> None:
        if name.strip():
            self.tabs.setTabText(index, name.strip())
            self._schedule_save()

    def duplicate_page(self, index: int) -> RepeaterPage:
        data = self.page(index).to_dict()
        data.update(history=[], index=-1)
        return self.add_page(f"{self.tabs.tabText(index)} (copy)", data)

    def close_page(self, index: int) -> None:
        page = self.page(index)
        page.cancel()
        self.tabs.removeTab(index)
        page.deleteLater()
        self._schedule_save()

    def close_other_pages(self, keep: int) -> None:
        kept = self.page(keep)
        for index in reversed(range(self.tabs.count())):
            if self.page(index) is not kept:
                self.close_page(index)

    def _on_finished(self, future: concurrent.futures.Future) -> None:
        for page in self.pages():
            if page.handle_finished(future):
                return

    def _prompt_rename(self, index: int) -> None:
        if index < 0:
            return
        name, ok = QInputDialog.getText(
            self, "Rename tab", "Tab name:", text=self.tabs.tabText(index)
        )
        if ok:
            self.rename_page(index, name)

    def _show_tab_menu(self, pos: QPoint) -> None:
        index = self.tabs.tabBar().tabAt(pos)
        if index < 0:
            return
        menu = QMenu(self)
        menu.addAction("Rename...", lambda: self._prompt_rename(index))
        menu.addAction("Duplicate", lambda: self.duplicate_page(index))
        menu.addSeparator()
        menu.addAction("Close", lambda: self.close_page(index))
        other = menu.addAction("Close other tabs", lambda: self.close_other_pages(index))
        other.setEnabled(self.tabs.count() > 1)
        menu.exec(self.tabs.tabBar().mapToGlobal(pos))

    # ------------------------------------------------------------------ persistence

    def _schedule_save(self, *_args) -> None:
        if not self._loading:
            self._save_timer.start()

    def save(self) -> None:
        self._save_timer.stop()
        if self._loading or self.session.closed:
            return
        self.session.set_setting(
            TABS_SETTING,
            {
                "next_number": self._next_number,
                "current": self.tabs.currentIndex(),
                "tabs": [
                    {"name": self.tabs.tabText(i), **page.to_dict()}
                    for i, page in enumerate(self.pages())
                ],
            },
        )

    def load(self) -> None:
        self._save_timer.stop()
        self._loading = True
        try:
            while self.tabs.count():
                self.close_page(0)
            saved = self.session.get_setting(TABS_SETTING, {}) or {}
            self._next_number = saved.get("next_number", 1)
            for data in saved.get("tabs", []):
                self.add_page(data.get("name"), data)
            if not self.tabs.count():
                self.add_page()
            self.tabs.setCurrentIndex(max(0, min(saved.get("current", 0), self.tabs.count() - 1)))
        finally:
            self._loading = False

    def shutdown(self) -> None:
        self.save()
        self.engine.close()
