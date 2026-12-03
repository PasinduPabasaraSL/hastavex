from datetime import datetime
from enum import IntEnum

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt
from PySide6.QtGui import QColor

from hastavex.core.models import FlowRecord

ModelIndex = QModelIndex | QPersistentModelIndex


class Column(IntEnum):
    SEQ = 0
    HOST = 1
    METHOD = 2
    PATH = 3
    STATUS = 4
    LENGTH = 5
    MIME = 6
    TIME = 7
    STARTED = 8
    FLAGS = 9


HEADERS = {
    Column.SEQ: "#",
    Column.HOST: "Host",
    Column.METHOD: "Method",
    Column.PATH: "URL",
    Column.STATUS: "Status",
    Column.LENGTH: "Length",
    Column.MIME: "MIME type",
    Column.TIME: "Time (ms)",
    Column.STARTED: "Started",
    Column.FLAGS: "Flags",
}

FLOW_ROLE = Qt.ItemDataRole.UserRole + 1
_ERROR_COLOR = QColor("#d9534f")
_ROOT = QModelIndex()


class HistoryModel(QAbstractTableModel):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._records: list[FlowRecord] = []
        self._rows: dict[str, int] = {}

    def upsert(self, record: FlowRecord) -> None:
        row = self._rows.get(record.id)
        if row is None:
            row = len(self._records)
            self.beginInsertRows(QModelIndex(), row, row)
            self._records.append(record)
            self._rows[record.id] = row
            self.endInsertRows()
        else:
            self._records[row] = record
            self.dataChanged.emit(self.index(row, 0), self.index(row, len(Column) - 1))

    def clear(self) -> None:
        self.beginResetModel()
        self._records.clear()
        self._rows.clear()
        self.endResetModel()

    def record(self, row: int) -> FlowRecord:
        return self._records[row]

    def rowCount(self, parent: ModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(self._records)

    def columnCount(self, parent: ModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(Column)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return HEADERS[Column(section)]
        return None

    def data(self, index: ModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        record = self._records[index.row()]
        column = Column(index.column())

        if role == FLOW_ROLE:
            return record
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display(record, column)
        if role == Qt.ItemDataRole.UserRole:
            return self._sort_key(record, column)
        if role == Qt.ItemDataRole.ForegroundRole and record.error:
            return _ERROR_COLOR
        if role == Qt.ItemDataRole.ToolTipRole:
            return record.error or record.request.url
        if role == Qt.ItemDataRole.TextAlignmentRole and column in (
            Column.SEQ,
            Column.STATUS,
            Column.LENGTH,
            Column.TIME,
        ):
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    @staticmethod
    def _display(record: FlowRecord, column: Column) -> str:
        resp = record.response
        match column:
            case Column.SEQ:
                return str(record.seq)
            case Column.HOST:
                return f"{record.request.scheme}://{record.request.host}"
            case Column.METHOD:
                return record.request.method
            case Column.PATH:
                return record.request.path
            case Column.STATUS:
                return str(resp.status_code) if resp else ("Error" if record.error else "")
            case Column.LENGTH:
                return str(len(resp.body)) if resp else ""
            case Column.MIME:
                return resp.mime_type if resp else ""
            case Column.TIME:
                duration = record.duration_ms
                return "" if duration is None else str(duration)
            case Column.STARTED:
                return datetime.fromtimestamp(record.timestamp_start).strftime("%H:%M:%S")
            case Column.FLAGS:
                return ", ".join(sorted(record.tags))

    @staticmethod
    def _sort_key(record: FlowRecord, column: Column):
        resp = record.response
        match column:
            case Column.SEQ:
                return record.seq
            case Column.STATUS:
                return resp.status_code if resp else 0
            case Column.LENGTH:
                return len(resp.body) if resp else -1
            case Column.TIME:
                return record.duration_ms if record.duration_ms is not None else -1
            case Column.STARTED:
                return record.timestamp_start
            case _:
                return HistoryModel._display(record, column)
