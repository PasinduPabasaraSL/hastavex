from PySide6.QtCore import QModelIndex, QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLineEdit,
    QMenu,
    QPushButton,
    QSplitter,
    QTableView,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.history_filter import ALL_STATUS_CLASSES, NO_RESPONSE, HistoryFilter
from hastavex.core.intercept import STATIC_EXTENSIONS
from hastavex.core.models import FlowRecord, FlowSummary
from hastavex.core.scope import Scope, ScopeRule
from hastavex.ui.history_model import HIGHLIGHT_COLORS, Column, HistoryFilterProxy, HistoryModel
from hastavex.ui.hub import hub
from hastavex.ui.session import Session
from hastavex.ui.widgets.message_view import MessageView

FILTER_SETTING = "history_filter"
_FILTER_DELAY_MS = 250
_STATUS_LABELS = {
    NO_RESPONSE: "No response",
    1: "1xx",
    2: "2xx",
    3: "3xx",
    4: "4xx",
    5: "5xx",
}
_COLUMN_WIDTHS = {
    Column.SEQ: 60,
    Column.HOST: 230,
    Column.METHOD: 70,
    Column.STATUS: 60,
    Column.LENGTH: 80,
    Column.MIME: 130,
    Column.TIME: 80,
    Column.STARTED: 80,
    Column.FLAGS: 100,
    Column.COMMENT: 160,
}


class HistoryView(QWidget):
    """Flow table with request/response panes. Also used (without filter bar) by the site map."""

    send_to_repeater = Signal(object)
    """Emitted with a FlowRecord for each flow the user sends to Repeater."""
    send_to_intruder = Signal(object)
    """Emitted with a FlowRecord to seed an Intruder attack."""

    def __init__(
        self,
        session: Session,
        model: HistoryModel,
        show_filter_bar: bool = True,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.session = session
        self.model = model
        self._current_id: str | None = None
        self._follow_tail = show_filter_bar
        self._persist_filter = show_filter_bar

        self.filtered = HistoryFilterProxy(self)
        self.filtered.setSourceModel(model)
        self.filtered.set_scope(session.scope)

        layout = QVBoxLayout(self)
        self.filter_bar = self._build_filter_bar() if show_filter_bar else None
        if self.filter_bar is not None:
            layout.addLayout(self.filter_bar)

        self.table = self._build_table()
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
        layout.addWidget(splitter)

        session.summary_updated.connect(self._on_summary_updated)
        session.scope_changed.connect(self.filtered.set_scope)
        session.reset.connect(self._on_reset)
        self.filtered.rowsAboutToBeInserted.connect(self._remember_scroll_position)
        self.filtered.rowsInserted.connect(self._scroll_if_following)
        self.filtered.modelReset.connect(self._clear_details)

        if self.filter_bar is not None:
            self._load_filter()

    # ------------------------------------------------------------------ construction

    def _build_filter_bar(self) -> QHBoxLayout:
        self.filter_edit = QLineEdit(placeholderText="Filter (URL, status, MIME, comment...)")
        self.filter_edit.setClearButtonEnabled(True)
        self.regex_check = QCheckBox("Regex")
        self.bodies_check = QCheckBox("Search bodies")
        self.bodies_check.setToolTip("Also match request/response headers and bodies (exact case)")
        self.scope_check = QCheckBox("In scope only")

        self.status_button = QToolButton(text="Status")
        self.status_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        status_menu = QMenu(self.status_button)
        self.status_actions: dict[int, QAction] = {}
        for status_class, label in _STATUS_LABELS.items():
            action = status_menu.addAction(label)
            action.setCheckable(True)
            action.setChecked(True)
            action.toggled.connect(self._apply_filter)
            self.status_actions[status_class] = action
        self.status_button.setMenu(status_menu)

        self.more_button = QToolButton(text="More")
        self.more_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        more_menu = QMenu(self.more_button)
        self.hide_static_action = more_menu.addAction("Hide static files (images, CSS, JS, fonts)")
        self.annotated_action = more_menu.addAction("Only highlighted or commented items")
        for action in (self.hide_static_action, self.annotated_action):
            action.setCheckable(True)
            action.toggled.connect(self._apply_filter)
        self.more_button.setMenu(more_menu)

        self.clear_button = QPushButton("Clear history")
        self.clear_button.clicked.connect(self.session.clear_history)

        self._filter_timer = QTimer(self, singleShot=True, interval=_FILTER_DELAY_MS)
        self._filter_timer.timeout.connect(self._apply_filter)
        self.filter_edit.textChanged.connect(self._filter_timer.start)
        for check in (self.regex_check, self.bodies_check, self.scope_check):
            check.toggled.connect(self._apply_filter)

        bar = QHBoxLayout()
        bar.addWidget(self.filter_edit, 1)
        for widget in (
            self.regex_check,
            self.bodies_check,
            self.scope_check,
            self.status_button,
            self.more_button,
            self.clear_button,
        ):
            bar.addWidget(widget)
        return bar

    def _build_table(self) -> QTableView:
        table = QTableView()
        table.setModel(self.filtered)
        table.setSortingEnabled(True)
        table.sortByColumn(Column.SEQ, Qt.SortOrder.AscendingOrder)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(22)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(Column.PATH, QHeaderView.ResizeMode.Stretch)
        for column, width in _COLUMN_WIDTHS.items():
            table.setColumnWidth(column, width)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._show_context_menu)
        table.selectionModel().currentRowChanged.connect(self._on_current_changed)

        delete = QAction("Delete", table, shortcut=QKeySequence.StandardKey.Delete)
        delete.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        delete.triggered.connect(self.delete_selected)
        table.addAction(delete)
        repeater = QAction("Send to Repeater", table, shortcut=QKeySequence("Ctrl+R"))
        repeater.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        repeater.triggered.connect(self.send_selected_to_repeater)
        table.addAction(repeater)
        intruder = QAction("Send to Intruder", table, shortcut=QKeySequence("Ctrl+I"))
        intruder.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        intruder.triggered.connect(self.send_selected_to_intruder)
        table.addAction(intruder)
        return table

    # ------------------------------------------------------------------ filtering

    def current_filter(self) -> HistoryFilter:
        if self.filter_bar is None:
            return self.filtered.history_filter
        return HistoryFilter(
            text=self.filter_edit.text(),
            regex=self.regex_check.isChecked(),
            search_bodies=self.bodies_check.isChecked(),
            in_scope_only=self.scope_check.isChecked(),
            status_classes=frozenset(c for c, a in self.status_actions.items() if a.isChecked()),
            hide_extensions=STATIC_EXTENSIONS
            if self.hide_static_action.isChecked()
            else frozenset(),
            only_annotated=self.annotated_action.isChecked(),
        )

    def _apply_filter(self) -> None:
        if self.session.closed:
            return
        history_filter = self.current_filter()
        error = history_filter.validate()
        self.filter_edit.setStyleSheet("border: 1px solid #d9534f;" if error else "")
        self.filter_edit.setToolTip(error or "")
        if error:
            return
        hidden = len(ALL_STATUS_CLASSES) - len(history_filter.status_classes)
        self.status_button.setText(f"Status ({hidden} hidden)" if hidden else "Status")

        if history_filter.search_bodies and history_filter.text:
            text = history_filter.text
            self.filtered.set_filter(
                history_filter,
                body_matcher=lambda flow_id: bool(self.session.search(text, [flow_id])),
                known_hits=self.session.search(text),
            )
        else:
            self.filtered.set_filter(history_filter)
        if self._persist_filter:
            self.session.set_setting(FILTER_SETTING, history_filter.to_dict())

    def _load_filter(self) -> None:
        saved = HistoryFilter.from_dict(self.session.get_setting(FILTER_SETTING, {}))
        self._persist_filter = False
        widgets = (
            self.filter_edit,
            self.regex_check,
            self.bodies_check,
            self.scope_check,
            *self.status_actions.values(),
            self.hide_static_action,
            self.annotated_action,
        )
        for widget in widgets:
            widget.blockSignals(True)
        self.filter_edit.setText(saved.text)
        self.regex_check.setChecked(saved.regex)
        self.bodies_check.setChecked(saved.search_bodies)
        self.scope_check.setChecked(saved.in_scope_only)
        for status_class, action in self.status_actions.items():
            action.setChecked(status_class in saved.status_classes)
        self.hide_static_action.setChecked(bool(saved.hide_extensions))
        self.annotated_action.setChecked(saved.only_annotated)
        for widget in widgets:
            widget.blockSignals(False)
        self._apply_filter()
        self._persist_filter = True

    def set_prefix(self, prefix: tuple[str, str] | None) -> None:
        self.filtered.set_prefix(prefix)

    # ------------------------------------------------------------------ selection & details

    def selected_summaries(self) -> list[FlowSummary]:
        rows = self.table.selectionModel().selectedRows()
        return sorted((self.filtered.summary_at(i) for i in rows), key=lambda s: s.seq)

    def _on_current_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        summary = self.filtered.summary_at(current)
        self._current_id = summary.id
        self._show(self.session.load(summary.id))

    def _on_summary_updated(self, summary: FlowSummary) -> None:
        if summary.id == self._current_id:
            self._show(self.session.load(summary.id))

    def _on_reset(self) -> None:
        self._clear_details()
        if self.filter_bar is not None:
            self._load_filter()

    def _show(self, record: FlowRecord | None) -> None:
        if record is None:
            self._clear_details()
            return
        self.request_view.set_message(record.request.raw_head(), record.request.content)
        if record.response is not None:
            self.response_view.set_message(record.response.raw_head(), record.response.content)
        elif record.error:
            self.response_view.set_text(f"[Error] {record.error}")
        else:
            self.response_view.set_text("[Waiting for response...]")

    def _clear_details(self) -> None:
        self._current_id = None
        self.request_view.clear()
        self.response_view.clear()

    def _remember_scroll_position(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        bar = self.table.verticalScrollBar()
        self._follow_tail = bar.value() >= bar.maximum() - 2

    def _scroll_if_following(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        if self._follow_tail and self.filter_bar is not None:
            self.table.scrollToBottom()

    # ------------------------------------------------------------------ actions

    def _show_context_menu(self, pos: QPoint) -> None:
        selected = self.selected_summaries()
        if not selected:
            return
        ids = [s.id for s in selected]
        menu = QMenu(self)

        repeater = menu.addAction("Send to Repeater", self.send_selected_to_repeater)
        repeater.setShortcut(QKeySequence("Ctrl+R"))
        intruder = menu.addAction("Send to Intruder", self.send_selected_to_intruder)
        intruder.setShortcut(QKeySequence("Ctrl+I"))
        comparer_menu = menu.addMenu("Send to Comparer")
        comparer_menu.addAction("Request", lambda: self.send_selected_to_comparer("request"))
        response = comparer_menu.addAction(
            "Response", lambda: self.send_selected_to_comparer("response")
        )
        response.setEnabled(any(s.status for s in selected))
        menu.addSeparator()
        highlight_menu = menu.addMenu("Highlight")
        highlight_menu.addAction("None", lambda: self.session.annotate(ids, highlight=None))
        for name in HIGHLIGHT_COLORS:
            highlight_menu.addAction(
                name.title(), lambda n=name: self.session.annotate(ids, highlight=n)
            )
        label = "Edit comment..." if selected[0].comment else "Add comment..."
        menu.addAction(label, lambda: self.edit_comment(selected))
        menu.addSeparator()

        menu.addAction("Add host to scope", lambda: self.add_to_scope(selected, False))
        if len(selected) == 1:
            menu.addAction("Add URL folder to scope", lambda: self.add_to_scope(selected, True))
        menu.addAction("Exclude host from scope", lambda: self.exclude_from_scope(selected))
        menu.addSeparator()

        menu.addAction(
            "Copy URL" if len(ids) == 1 else "Copy URLs", lambda: self.copy_urls(selected)
        )
        noun = "item" if len(ids) == 1 else f"{len(ids)} items"
        menu.addAction(f"Delete {noun}", self.delete_selected)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def edit_comment(self, selected: list[FlowSummary]) -> None:
        text, ok = QInputDialog.getText(self, "Comment", "Comment:", text=selected[0].comment)
        if ok:
            self.session.annotate([s.id for s in selected], comment=text.strip())

    def add_to_scope(self, selected: list[FlowSummary], include_path: bool) -> None:
        scope = self.session.scope
        for summary in selected:
            url = summary.url.split("?", 1)[0]
            if include_path:
                url = url.rsplit("/", 1)[0] + "/"
            scope = scope.with_include(ScopeRule.for_url(url, include_path=include_path))
        self.session.set_scope(scope)

    def exclude_from_scope(self, selected: list[FlowSummary]) -> None:
        scope: Scope = self.session.scope
        for summary in selected:
            scope = scope.with_exclude(ScopeRule.for_url(summary.url, include_path=False))
        self.session.set_scope(scope)

    def send_selected_to_repeater(self) -> None:
        for summary in self.selected_summaries():
            if (record := self.session.load(summary.id)) is not None:
                self.send_to_repeater.emit(record)

    def send_selected_to_intruder(self) -> None:
        selected = self.selected_summaries()
        if selected and (record := self.session.load(selected[0].id)) is not None:
            self.send_to_intruder.emit(record)

    def send_selected_to_comparer(self, part: str) -> None:
        for summary in self.selected_summaries():
            record = self.session.load(summary.id)
            if record is None:
                continue
            message = record.request if part == "request" else record.response
            if message is not None:
                label = f"#{summary.seq} {part}: {summary.method} {summary.url}"
                hub().send_to_comparer.emit(label, message.raw_head() + message.content)

    def copy_urls(self, selected: list[FlowSummary]) -> None:
        QGuiApplication.clipboard().setText("\n".join(s.url for s in selected))

    def delete_selected(self) -> None:
        ids = [s.id for s in self.selected_summaries()]
        if ids:
            self.session.delete(ids)
