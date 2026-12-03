from collections import deque
from dataclasses import dataclass
from typing import Protocol

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.intercept import InterceptedMessage, Phase
from hastavex.core.rawhttp import editable_text, parse_request, parse_response
from hastavex.ui.widgets.message_view import MessageView


class InterceptController(Protocol):
    def forward(self, flow_id: str, edited_text: str | None = None) -> None: ...

    def drop(self, flow_id: str) -> None: ...


@dataclass(slots=True)
class _Pending:
    message: InterceptedMessage
    text: str


def _describe(message: InterceptedMessage) -> str:
    req = message.record.request
    if message.phase == "request":
        return f"Request to {req.url}"
    status = message.record.response.status_code if message.record.response else "?"
    return f"Response ({status}) from {req.url}"


class InterceptView(QWidget):
    requests_toggled = Signal(bool)
    responses_toggled = Signal(bool)
    queue_changed = Signal(int)
    send_to_repeater = Signal(object, object)
    """(FlowRecord, request text or None): the shown message's request, including any edits."""
    send_to_intruder = Signal(object)
    """FlowRecord of the shown message, to seed an Intruder attack."""

    def __init__(self, controller: InterceptController, parent=None) -> None:
        super().__init__(parent)
        self._controller = controller
        self._queue: deque[_Pending] = deque()
        self._shown_text = ""

        self.intercept_button = QPushButton("Intercept is off", checkable=True)
        self.intercept_button.setMinimumWidth(130)
        self.responses_check = QCheckBox("Intercept responses")
        self.forward_button = QPushButton("Forward")
        self.drop_button = QPushButton("Drop")
        self.forward_all_button = QPushButton("Forward all")
        self.forward_button.setToolTip("Send this message (Ctrl+F)")
        self.drop_button.setToolTip("Discard this message and close the connection (Ctrl+D)")
        self.repeater_button = QPushButton("Send to Repeater")
        self.repeater_button.setToolTip(
            "Copy this request, with your edits, to a new Repeater tab (Ctrl+R)"
        )
        self.intruder_button = QPushButton("Send to Intruder")
        self.intruder_button.setToolTip("Copy this request to Intruder (Ctrl+I)")

        toolbar = QHBoxLayout()
        for widget in (
            self.intercept_button,
            self.responses_check,
            self.forward_button,
            self.drop_button,
            self.forward_all_button,
        ):
            toolbar.addWidget(widget)
        toolbar.addStretch(1)
        toolbar.addWidget(self.repeater_button)
        toolbar.addWidget(self.intruder_button)

        self.info_label = QLabel()
        self.info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.editor = MessageView("Message", editable=True)

        layout = QVBoxLayout(self)
        layout.addLayout(toolbar)
        layout.addWidget(self.info_label)
        layout.addWidget(self.editor)

        self.intercept_button.toggled.connect(self._on_intercept_toggled)
        self.responses_check.toggled.connect(self.responses_toggled)
        self.forward_button.clicked.connect(self.forward_current)
        self.drop_button.clicked.connect(self.drop_current)
        self.forward_all_button.clicked.connect(self.forward_all)
        self.repeater_button.clicked.connect(self.send_current_to_repeater)
        self.intruder_button.clicked.connect(self.send_current_to_intruder)
        for keys, slot in (
            ("Ctrl+F", self.forward_current),
            ("Ctrl+D", self.drop_current),
            ("Ctrl+R", self.send_current_to_repeater),
            ("Ctrl+I", self.send_current_to_intruder),
        ):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(slot)

        self._refresh()

    @property
    def pending_count(self) -> int:
        return len(self._queue)

    def add_message(self, message: InterceptedMessage) -> None:
        record = message.record
        if message.phase == "request":
            text, _ = editable_text(record.request.raw_head(), record.request.content)
        else:
            assert record.response is not None
            text, _ = editable_text(record.response.raw_head(), record.response.content)
        self._queue.append(_Pending(message, text))
        if len(self._queue) == 1:
            self._show_current()
        self._refresh()

    def _current_edit(self) -> str | None:
        """Edited text of the shown message, or None if unchanged. Raises ValueError if invalid."""
        text = self.editor.text()
        if text == self._shown_text:
            return None
        parse = parse_request if self._queue[0].message.phase == "request" else parse_response
        parse(text)
        return text

    def forward_current(self) -> None:
        if not self._queue:
            return
        try:
            edited = self._current_edit()
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid message", str(exc))
            return
        self._controller.forward(self._queue[0].message.flow_id, edited)
        self._advance()

    def send_current_to_repeater(self) -> None:
        if not self._queue:
            return
        message = self._queue[0].message
        text = self.editor.text() if message.phase == "request" else None
        self.send_to_repeater.emit(message.record, text)

    def send_current_to_intruder(self) -> None:
        if self._queue:
            self.send_to_intruder.emit(self._queue[0].message.record)

    def drop_current(self) -> None:
        if not self._queue:
            return
        self._controller.drop(self._queue[0].message.flow_id)
        self._advance()

    def forward_all(self) -> None:
        if not self._queue:
            return
        try:
            self._current_edit()
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid message", str(exc))
            return
        self.release_phase(None)

    def release_phase(self, phase: Phase | None) -> None:
        """Forward every queued message of ``phase`` (all if None).

        The message being edited keeps its edits if they are valid, otherwise goes out unchanged.
        """
        if not self._queue:
            return
        head = self._queue[0]
        try:
            head_edit = self._current_edit()
        except ValueError:
            head_edit = None
        kept: deque[_Pending] = deque()
        for pending in self._queue:
            if phase is None or pending.message.phase == phase:
                edit = head_edit if pending is head else None
                self._controller.forward(pending.message.flow_id, edit)
            else:
                kept.append(pending)
        self._queue = kept
        if not kept or kept[0] is not head:
            self._show_current()
        self._refresh()

    def discard_all(self) -> None:
        """Forget queued messages without sending commands (the proxy already released them)."""
        self._queue.clear()
        self._show_current()
        self._refresh()

    def _advance(self) -> None:
        self._queue.popleft()
        self._show_current()
        self._refresh()

    def _show_current(self) -> None:
        if not self._queue:
            self.editor.set_title("Message")
            self.editor.clear()
            self.editor.set_read_only(True)
            self._shown_text = ""
            return
        current = self._queue[0]
        self.editor.set_title(current.message.phase.title())
        self.editor.set_read_only(False)
        self.editor.set_text(current.text)
        self._shown_text = self.editor.text()
        self.editor.editor.setFocus()

    def _on_intercept_toggled(self, on: bool) -> None:
        self.intercept_button.setText("Intercept is on" if on else "Intercept is off")
        self.requests_toggled.emit(on)

    def _refresh(self) -> None:
        has_pending = bool(self._queue)
        buttons = (
            self.forward_button,
            self.drop_button,
            self.forward_all_button,
            self.repeater_button,
            self.intruder_button,
        )
        for button in buttons:
            button.setEnabled(has_pending)
        if has_pending:
            self.info_label.setText(
                f"{_describe(self._queue[0].message)}    ({len(self._queue)} queued)"
            )
        else:
            on = self.intercept_button.isChecked() or self.responses_check.isChecked()
            self.info_label.setText(
                "Waiting for traffic..." if on else "Intercept is off - traffic passes through."
            )
        self.queue_changed.emit(len(self._queue))
