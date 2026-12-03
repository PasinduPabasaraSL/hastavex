from collections.abc import Callable
from datetime import datetime
from enum import IntEnum

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    QSortFilterProxyModel,
    Qt,
)
from PySide6.QtGui import QColor

from hastavex.core.history_filter import HistoryFilter
from hastavex.core.models import FlowSummary
from hastavex.core.scope import Scope
from hastavex.ui.session import Session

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
    COMMENT = 10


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
    Column.COMMENT: "Comment",
}

HIGHLIGHT_COLORS = {
    "red": QColor("#f4a6a6"),
    "orange": QColor("#f8c78f"),
    "yellow": QColor("#f5e88c"),
    "green": QColor("#a9dfa3"),
    "cyan": QColor("#9edfe0"),
    "blue": QColor("#a9c3f0"),
    "pink": QColor("#f3b4d6"),
    "magenta": QColor("#d6a8ef"),
    "gray": QColor("#c9c9c9"),
}

SUMMARY_ROLE = Qt.ItemDataRole.UserRole + 1
_SORT_ROLE = Qt.ItemDataRole.UserRole
_ERROR_COLOR = QColor("#d9534f")
_HIGHLIGHT_TEXT = QColor("#1a1a1a")
_ROOT = QModelIndex()
_RIGHT_ALIGNED = {Column.SEQ, Column.STATUS, Column.LENGTH, Column.TIME}


def _body_key(summary: FlowSummary) -> tuple:
    """Changes whenever a flow's stored content may have changed (e.g. its response arrived)."""
    return (summary.status, summary.length, summary.timestamp_end, summary.tags)


class HistoryModel(QAbstractTableModel):
    """All flows of the open project, kept in sync with the session."""

    def __init__(self, session: Session, parent=None) -> None:
        super().__init__(parent)
        self.session = session
        self._summaries: list[FlowSummary] = []
        self._rows: dict[str, int] = {}
        session.summary_updated.connect(self.upsert)
        session.summaries_removed.connect(self.remove)
        session.reset.connect(self.reload)
        self.reload()

    def reload(self) -> None:
        self.beginResetModel()
        self._summaries = self.session.summaries()
        self._rows = {s.id: row for row, s in enumerate(self._summaries)}
        self.endResetModel()

    def upsert(self, summary: FlowSummary) -> None:
        row = self._rows.get(summary.id)
        if row is None:
            row = len(self._summaries)
            self.beginInsertRows(_ROOT, row, row)
            self._summaries.append(summary)
            self._rows[summary.id] = row
            self.endInsertRows()
        else:
            self._summaries[row] = summary
            self.dataChanged.emit(self.index(row, 0), self.index(row, len(Column) - 1))

    def remove(self, flow_ids: list[str]) -> None:
        doomed = set(flow_ids)
        self.beginResetModel()
        self._summaries = [s for s in self._summaries if s.id not in doomed]
        self._rows = {s.id: row for row, s in enumerate(self._summaries)}
        self.endResetModel()

    def summary(self, row: int) -> FlowSummary:
        return self._summaries[row]

    def all_summaries(self) -> list[FlowSummary]:
        return list(self._summaries)

    def rowCount(self, parent: ModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(self._summaries)

    def columnCount(self, parent: ModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(Column)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return HEADERS[Column(section)]
        return None

    def data(self, index: ModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        summary = self._summaries[index.row()]
        column = Column(index.column())

        match role:
            case Qt.ItemDataRole.DisplayRole:
                return self._display(summary, column)
            case _ if role == SUMMARY_ROLE:
                return summary
            case _ if role == _SORT_ROLE:
                return self._sort_key(summary, column)
            case Qt.ItemDataRole.BackgroundRole if summary.highlight:
                return HIGHLIGHT_COLORS.get(summary.highlight)
            case Qt.ItemDataRole.ForegroundRole if summary.highlight:
                return _HIGHLIGHT_TEXT
            case Qt.ItemDataRole.ForegroundRole if summary.error:
                return _ERROR_COLOR
            case Qt.ItemDataRole.ToolTipRole:
                return summary.error or summary.comment or summary.url
            case Qt.ItemDataRole.TextAlignmentRole if column in _RIGHT_ALIGNED:
                return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    @staticmethod
    def _display(s: FlowSummary, column: Column) -> str:
        match column:
            case Column.SEQ:
                return str(s.seq)
            case Column.HOST:
                return s.url[: len(s.url) - len(s.path)]
            case Column.METHOD:
                return s.method
            case Column.PATH:
                return s.path
            case Column.STATUS:
                return str(s.status) if s.status else ("Error" if s.error else "")
            case Column.LENGTH:
                return "" if s.length is None else str(s.length)
            case Column.MIME:
                return s.mime
            case Column.TIME:
                return "" if s.duration_ms is None else str(s.duration_ms)
            case Column.STARTED:
                return datetime.fromtimestamp(s.timestamp_start).strftime("%H:%M:%S")
            case Column.FLAGS:
                return ", ".join(sorted(s.tags))
            case Column.COMMENT:
                return s.comment

    @staticmethod
    def _sort_key(s: FlowSummary, column: Column):
        match column:
            case Column.SEQ:
                return s.seq
            case Column.STATUS:
                return s.status or 0
            case Column.LENGTH:
                return -1 if s.length is None else s.length
            case Column.TIME:
                return -1 if s.duration_ms is None else s.duration_ms
            case Column.STARTED:
                return s.timestamp_start
            case _:
                return HistoryModel._display(s, column)


class HistoryFilterProxy(QSortFilterProxyModel):
    """Applies a ``HistoryFilter`` and, for the site map, a URL prefix."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setSortRole(_SORT_ROLE)
        self.history_filter = HistoryFilter()
        self.scope = Scope()
        self.prefix: tuple[str, str] | None = None
        """(origin, path prefix) such as ("https://example.com", "/api")."""
        self._body_matcher: Callable[[str], bool] | None = None
        self._body_cache: dict[str, tuple[tuple, bool]] = {}

    def set_filter(
        self,
        history_filter: HistoryFilter,
        body_matcher: Callable[[str], bool] | None = None,
        known_hits: set[str] | None = None,
    ) -> None:
        """``body_matcher`` checks one flow; ``known_hits`` pre-seeds the cache for all rows."""
        self.beginFilterChange()
        self.history_filter = history_filter
        self._body_matcher = body_matcher
        self._body_cache.clear()
        if body_matcher is not None and known_hits is not None:
            for summary in self.sourceModel().all_summaries():
                self._body_cache[summary.id] = (_body_key(summary), summary.id in known_hits)
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def _body_match(self, summary: FlowSummary) -> bool:
        f = self.history_filter
        if self._body_matcher is None or not (f.search_bodies and f.text):
            return False
        key = _body_key(summary)
        cached = self._body_cache.get(summary.id)
        if cached is not None and cached[0] == key:
            return cached[1]
        result = self._body_matcher(summary.id)
        self._body_cache[summary.id] = (key, result)
        return result

    def set_scope(self, scope: Scope) -> None:
        self.beginFilterChange()
        self.scope = scope
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def set_prefix(self, prefix: tuple[str, str] | None) -> None:
        self.beginFilterChange()
        self.prefix = prefix
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def summary_at(self, index: QModelIndex) -> FlowSummary:
        return self.data(index, SUMMARY_ROLE)

    def filterAcceptsRow(self, source_row: int, source_parent: ModelIndex) -> bool:
        summary: FlowSummary = self.sourceModel().summary(source_row)
        if self.prefix is not None:
            origin, path_prefix = self.prefix
            url = summary.url
            if url[: len(url) - len(summary.path)] != origin:
                return False
            path = summary.path.split("?", 1)[0]
            if path_prefix and not (path == path_prefix or path.startswith(path_prefix + "/")):
                return False
        return self.history_filter.accepts(summary, self.scope, self._body_match(summary))
