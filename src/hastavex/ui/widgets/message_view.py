from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QVBoxLayout, QWidget

from hastavex.ui.hub import hub

MAX_DISPLAY_BYTES = 512 * 1024


def render_message(head: bytes, content: bytes) -> str:
    text = head.decode("utf-8", "replace")
    if not content:
        return text
    if b"\x00" in content[:4096]:
        return text + f"[{len(content)} bytes of binary data]"
    shown = content[:MAX_DISPLAY_BYTES]
    text += shown.decode("utf-8", "replace")
    if len(content) > MAX_DISPLAY_BYTES:
        text += f"\n\n[... truncated, {len(content) - MAX_DISPLAY_BYTES} more bytes]"
    return text


class MessageView(QWidget):
    """Monospaced view of a raw HTTP message, read-only unless ``editable``."""

    def __init__(self, title: str, editable: bool = False, parent=None) -> None:
        super().__init__(parent)
        self._title_text = title
        self._title = QLabel(f"<b>{title}</b>")
        self._editor = QPlainTextEdit(readOnly=not editable)
        self._editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self._editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._editor.customContextMenuRequested.connect(self._show_context_menu)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._title)
        layout.addWidget(self._editor)

    def set_message(self, head: bytes, content: bytes) -> None:
        self._editor.setPlainText(render_message(head, content))

    def set_title(self, title: str) -> None:
        self._title_text = title
        self._title.setText(f"<b>{title}</b>")

    def set_read_only(self, read_only: bool) -> None:
        self._editor.setReadOnly(read_only)

    @property
    def editor(self) -> QPlainTextEdit:
        return self._editor

    def set_text(self, text: str) -> None:
        self._editor.setPlainText(text)

    def text(self) -> str:
        return self._editor.toPlainText()

    def clear(self) -> None:
        self._editor.clear()

    def selected_or_all(self) -> str:
        return self._editor.textCursor().selectedText().replace("\u2029", "\n") or self.text()

    def send_to_decoder(self) -> None:
        hub().send_to_decoder.emit(self.selected_or_all().encode("utf-8"))

    def send_to_comparer(self) -> None:
        hub().send_to_comparer.emit(self._title_text, self.selected_or_all().encode("utf-8"))

    def _show_context_menu(self, pos: QPoint) -> None:
        menu = self._editor.createStandardContextMenu(pos)
        if self.text():
            has_selection = self._editor.textCursor().hasSelection()
            menu.addSeparator()
            menu.addAction(
                "Send selection to Decoder" if has_selection else "Send to Decoder",
                self.send_to_decoder,
            )
            menu.addAction(
                "Send selection to Comparer" if has_selection else "Send to Comparer",
                self.send_to_comparer,
            )
        menu.exec(self._editor.viewport().mapToGlobal(pos))
        menu.deleteLater()
