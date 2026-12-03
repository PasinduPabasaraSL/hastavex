from PySide6.QtCore import QItemSelection, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.models import FlowRecord
from hastavex.ui.history_model import FLOW_ROLE, Column, HistoryModel
from hastavex.ui.widgets.message_view import MessageView

_COLUMN_WIDTHS = {
    Column.SEQ: 60,
    Column.HOST: 240,
    Column.METHOD: 70,
    Column.STATUS: 60,
    Column.LENGTH: 80,
    Column.MIME: 130,
    Column.TIME: 80,
    Column.STARTED: 80,
    Column.FLAGS: 110,
}


class HistoryView(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._selected_id: str | None = None
        self._follow_tail = True

        self.model = HistoryModel(self)
        self.filtered = QSortFilterProxyModel(self)
        self.filtered.setSourceModel(self.model)
        self.filtered.setSortRole(Qt.ItemDataRole.UserRole)
        self.filtered.setFilterKeyColumn(-1)
        self.filtered.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

        self.filter_edit = QLineEdit(placeholderText="Filter (host, URL, status, MIME, flags...)")
        self.filter_edit.setClearButtonEnabled(True)
        self.clear_button = QPushButton("Clear history")
        toolbar = QHBoxLayout()
        toolbar.addWidget(self.filter_edit, 1)
        toolbar.addWidget(self.clear_button)

        self.table = QTableView()
        self.table.setModel(self.filtered)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(Column.SEQ, Qt.SortOrder.AscendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(22)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(Column.PATH, QHeaderView.ResizeMode.Stretch)
        for column, width in _COLUMN_WIDTHS.items():
            self.table.setColumnWidth(column, width)

        self.request_view = MessageView("Request")
        self.response_view = MessageView("Response")
        details = QSplitter(Qt.Orientation.Horizontal)
        details.addWidget(self.request_view)
        details.addWidget(self.response_view)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(details)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        layout = QVBoxLayout(self)
        layout.addLayout(toolbar)
        layout.addWidget(splitter)

        self.clear_button.clicked.connect(self.clear)
        self.filter_edit.textChanged.connect(self.filtered.setFilterFixedString)
        self.table.selectionModel().selectionChanged.connect(self._on_selection_changed)
        self.filtered.rowsAboutToBeInserted.connect(self._remember_scroll_position)
        self.filtered.rowsInserted.connect(self._scroll_if_following)

    def upsert(self, record: FlowRecord) -> None:
        self.model.upsert(record)
        if record.id == self._selected_id:
            self._show_record(record)

    def clear(self) -> None:
        self.model.clear()
        self._selected_id = None
        self.request_view.clear()
        self.response_view.clear()

    def _on_selection_changed(self, selected: QItemSelection, _deselected: QItemSelection) -> None:
        indexes = selected.indexes()
        if not indexes:
            return
        record = self.filtered.data(indexes[0], FLOW_ROLE)
        self._selected_id = record.id
        self._show_record(record)

    def _show_record(self, record: FlowRecord) -> None:
        self.request_view.set_message(record.request.raw_head(), record.request.content)
        if record.response is not None:
            self.response_view.set_message(record.response.raw_head(), record.response.content)
        elif record.error:
            self.response_view.set_text(f"[Error] {record.error}")
        else:
            self.response_view.set_text("[Waiting for response...]")

    def _remember_scroll_position(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        bar = self.table.verticalScrollBar()
        self._follow_tail = bar.value() >= bar.maximum() - 2

    def _scroll_if_following(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        if self._follow_tail:
            self.table.scrollToBottom()
