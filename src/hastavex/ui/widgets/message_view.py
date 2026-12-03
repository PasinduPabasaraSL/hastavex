from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QVBoxLayout, QWidget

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
    """Read-only, monospaced view of a raw HTTP message."""

    def __init__(self, title: str, parent=None) -> None:
        super().__init__(parent)
        self._title = QLabel(f"<b>{title}</b>")
        self._editor = QPlainTextEdit(readOnly=True)
        self._editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self._editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._title)
        layout.addWidget(self._editor)

    def set_message(self, head: bytes, content: bytes) -> None:
        self._editor.setPlainText(render_message(head, content))

    def set_text(self, text: str) -> None:
        self._editor.setPlainText(text)

    def text(self) -> str:
        return self._editor.toPlainText()

    def clear(self) -> None:
        self._editor.clear()
