from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFontDatabase, QGuiApplication, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.diff import DiffResult, Mode, diff, display_bytes

MAX_ITEMS = 100
COLORS = {"replace": "#ffe08a", "delete": "#f5b5b5", "insert": "#b9e6b9"}


@dataclass(frozen=True, slots=True)
class ComparerItem:
    number: int
    label: str
    data: bytes

    def describe(self) -> str:
        return f"#{self.number}  {self.label}  ({len(self.data):,} bytes)"


def _formats() -> dict[str, QTextCharFormat]:
    formats = {}
    for tag, color in COLORS.items():
        fmt = QTextCharFormat()
        fmt.setBackground(QColor(color))
        fmt.setForeground(QColor("black"))
        formats[tag] = fmt
    return formats


class ComparerTab(QWidget):
    """Pick two items and show their differences side by side."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.items: list[ComparerItem] = []
        self._next_number = 1
        self._changes: list[tuple[int, int]] = []
        self._change_index = -1
        self.result: DiffResult | None = None

        self.list_a = QListWidget()
        self.list_b = QListWidget()
        self.paste_button = QPushButton("Paste")
        self.paste_button.setToolTip("Add the clipboard text as a new item")
        self.remove_button = QPushButton("Remove")
        self.clear_button = QPushButton("Clear")
        self.words_button = QPushButton("Compare words")
        self.bytes_button = QPushButton("Compare bytes")

        lists = QHBoxLayout()
        for title, widget in (("Item 1", self.list_a), ("Item 2", self.list_b)):
            box = QVBoxLayout()
            box.addWidget(QLabel(f"<b>{title}</b>"))
            box.addWidget(widget)
            lists.addLayout(box)
        buttons = QVBoxLayout()
        for button in (self.paste_button, self.remove_button, self.clear_button):
            buttons.addWidget(button)
        buttons.addSpacing(12)
        buttons.addWidget(self.words_button)
        buttons.addWidget(self.bytes_button)
        buttons.addStretch(1)
        lists.addLayout(buttons)
        top = QWidget()
        top.setLayout(lists)

        self.summary_label = QLabel(
            "Send requests or responses here (right-click > Send to Comparer), then compare."
        )
        self.prev_button = QPushButton("Previous change")
        self.next_button = QPushButton("Next change")
        self.sync_check = QCheckBox("Sync scrolling", checked=True)
        self.view_a = self._make_view()
        self.view_b = self._make_view()
        nav = QHBoxLayout()
        nav.addWidget(self.summary_label, 1)
        for widget in (self.sync_check, self.prev_button, self.next_button):
            nav.addWidget(widget)
        views = QSplitter(Qt.Orientation.Horizontal)
        views.addWidget(self.view_a)
        views.addWidget(self.view_b)
        bottom = QWidget()
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.addLayout(nav)
        bottom_layout.addWidget(views)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(top)
        splitter.addWidget(bottom)
        splitter.setStretchFactor(1, 3)
        layout = QVBoxLayout(self)
        layout.addWidget(splitter)

        self.paste_button.clicked.connect(self.paste)
        self.remove_button.clicked.connect(self.remove_selected)
        self.clear_button.clicked.connect(self.clear_items)
        self.words_button.clicked.connect(lambda: self.compare("words"))
        self.bytes_button.clicked.connect(lambda: self.compare("bytes"))
        self.prev_button.clicked.connect(lambda: self.goto_change(self._change_index - 1))
        self.next_button.clicked.connect(lambda: self.goto_change(self._change_index + 1))
        self.view_a.verticalScrollBar().valueChanged.connect(
            lambda v: self._sync(self.view_a, self.view_b)
        )
        self.view_b.verticalScrollBar().valueChanged.connect(
            lambda v: self._sync(self.view_b, self.view_a)
        )
        self._refresh()

    @staticmethod
    def _make_view() -> QPlainTextEdit:
        view = QPlainTextEdit(readOnly=True)
        view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        return view

    # ------------------------------------------------------------------ items

    def add_item(self, label: str, data: bytes) -> ComparerItem:
        item = ComparerItem(self._next_number, label, data)
        self._next_number += 1
        self.items.append(item)
        del self.items[:-MAX_ITEMS]
        self._reload_lists()
        # Compare the two newest items by default.
        self.list_a.setCurrentRow(max(0, len(self.items) - 2))
        self.list_b.setCurrentRow(len(self.items) - 1)
        return item

    def paste(self) -> None:
        text = QGuiApplication.clipboard().text()
        if text:
            self.add_item("Pasted", text.encode("utf-8"))

    def remove_selected(self) -> None:
        rows = {self.list_a.currentRow(), self.list_b.currentRow()} - {-1}
        for row in sorted(rows, reverse=True):
            del self.items[row]
        self._reload_lists()

    def clear_items(self) -> None:
        self.items.clear()
        self._reload_lists()
        self._show(None, "words")

    def _reload_lists(self) -> None:
        for widget in (self.list_a, self.list_b):
            row = widget.currentRow()
            widget.clear()
            for item in self.items:
                widget.addItem(QListWidgetItem(item.describe()))
            if self.items:
                widget.setCurrentRow(min(max(row, 0), len(self.items) - 1))
        self._refresh()

    # ------------------------------------------------------------------ comparing

    def compare(self, mode: Mode) -> DiffResult | None:
        a, b = self.list_a.currentRow(), self.list_b.currentRow()
        if a < 0 or b < 0:
            return None
        result = diff(self.items[a].data, self.items[b].data, mode)
        self._show(result, mode)
        return result

    def _show(self, result: DiffResult | None, mode: Mode) -> None:
        self.result = result
        self.view_a.clear()
        self.view_b.clear()
        self._changes = []
        self._change_index = -1
        if result is None:
            self.summary_label.setText("")
            self._refresh()
            return
        formats = _formats()
        cursor_a, cursor_b = (
            QTextCursor(self.view_a.document()),
            QTextCursor(self.view_b.document()),
        )
        plain = QTextCharFormat()
        for segment in result.segments:
            a = display_bytes(segment.a) if mode == "bytes" else segment.a
            b = display_bytes(segment.b) if mode == "bytes" else segment.b
            if segment.tag != "equal":
                self._changes.append((cursor_a.position(), cursor_b.position()))
            fmt_a = formats["replace" if segment.tag == "replace" else "delete"]
            fmt_b = formats["replace" if segment.tag == "replace" else "insert"]
            cursor_a.insertText(a, plain if segment.tag == "equal" else fmt_a)
            cursor_b.insertText(b, plain if segment.tag == "equal" else fmt_b)

        if result.identical:
            self.summary_label.setText("The items are identical.")
        else:
            counts = result.counts()
            self.summary_label.setText(
                f"{len(self._changes)} differences ({mode}):  "
                f"{counts['replace']} modified, {counts['delete']} deleted, "
                f"{counts['insert']} added.  Yellow = modified, red = only in item 1, "
                "green = only in item 2."
            )
        for view in (self.view_a, self.view_b):
            view.moveCursor(QTextCursor.MoveOperation.Start)
        self._refresh()

    def goto_change(self, index: int) -> None:
        if not 0 <= index < len(self._changes):
            return
        self._change_index = index
        for view, position in zip((self.view_a, self.view_b), self._changes[index], strict=True):
            cursor = view.textCursor()
            cursor.setPosition(position)
            view.setTextCursor(cursor)
            view.centerCursor()
        self._refresh()

    def _sync(self, source: QPlainTextEdit, target: QPlainTextEdit) -> None:
        if not self.sync_check.isChecked():
            return
        src, dst = source.verticalScrollBar(), target.verticalScrollBar()
        if src.maximum() and dst.maximum():
            dst.blockSignals(True)
            dst.setValue(round(src.value() / src.maximum() * dst.maximum()))
            dst.blockSignals(False)

    def _refresh(self) -> None:
        ready = len(self.items) >= 1 and self.list_a.currentRow() >= 0
        self.words_button.setEnabled(ready)
        self.bytes_button.setEnabled(ready)
        self.remove_button.setEnabled(bool(self.items))
        self.clear_button.setEnabled(bool(self.items))
        self.prev_button.setEnabled(self._change_index > 0)
        self.next_button.setEnabled(self._change_index < len(self._changes) - 1)
