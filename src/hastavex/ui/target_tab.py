from dataclasses import replace
from urllib.parse import urlsplit

from PySide6.QtCore import QModelIndex, QPoint, Qt
from PySide6.QtGui import QBrush, QFont, QGuiApplication, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.models import FlowSummary
from hastavex.core.scope import ScopeRule
from hastavex.ui.history_model import HistoryModel
from hastavex.ui.history_view import HistoryView
from hastavex.ui.session import Session

NODE_ROLE = Qt.ItemDataRole.UserRole + 10
_OUT_OF_SCOPE = Qt.GlobalColor.gray
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin_parts(origin: str) -> tuple[str, str, int]:
    parts = urlsplit(origin)
    return parts.scheme, parts.hostname or "", parts.port or _DEFAULT_PORTS.get(parts.scheme, 0)


class SiteMapView(QWidget):
    """Tree of hosts and paths seen so far, with the flows under the selected node."""

    def __init__(self, session: Session, model: HistoryModel, parent=None) -> None:
        super().__init__(parent)
        self.session = session
        self.history_model = model
        self._nodes: dict[tuple[str, str], QStandardItem] = {}

        self.scope_only_check = QCheckBox("Show only in-scope items")
        self.tree_model = QStandardItemModel(self)
        self.tree = QTreeView()
        self.tree.setModel(self.tree_model)
        self.tree.setHeaderHidden(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.flows = HistoryView(session, model, show_filter_bar=False)
        self.flows.set_prefix(("", ""))

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(self.scope_only_check)
        left_layout.addWidget(self.tree)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(self.flows)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        layout = QVBoxLayout(self)
        layout.addWidget(splitter)

        session.summary_updated.connect(self.add_summary)
        session.summaries_removed.connect(self.rebuild)
        session.reset.connect(self.rebuild)
        session.scope_changed.connect(self._restyle)
        self.scope_only_check.toggled.connect(self._restyle)
        self.tree.selectionModel().currentChanged.connect(self._on_node_selected)
        self.tree.customContextMenuRequested.connect(self._show_context_menu)
        self.rebuild()

    def rebuild(self, *_args) -> None:
        self.tree_model.clear()
        self._nodes.clear()
        for summary in self.history_model.all_summaries():
            self.add_summary(summary, restyle=False)
        self.tree_model.sort(0)
        self.flows.set_prefix(("", ""))
        self._restyle()

    def add_summary(self, summary: FlowSummary, restyle: bool = True) -> None:
        origin = summary.url[: len(summary.url) - len(summary.path)]
        segments = [s for s in summary.path.split("?", 1)[0].split("/") if s]
        node = self._node(origin, "", self.tree_model.invisibleRootItem(), origin, restyle)
        prefix = ""
        for segment in segments:
            prefix += "/" + segment
            node = self._node(origin, prefix, node, segment, restyle)

    def _node(
        self, origin: str, prefix: str, parent: QStandardItem, label: str, restyle: bool
    ) -> QStandardItem:
        key = (origin, prefix)
        item = self._nodes.get(key)
        if item is not None:
            return item
        item = QStandardItem(label)
        item.setEditable(False)
        item.setData(key, NODE_ROLE)
        row = 0
        while row < parent.rowCount() and parent.child(row).text().lower() < label.lower():
            row += 1
        parent.insertRow(row, item)
        self._nodes[key] = item
        if restyle:
            in_scope = self._style(item)
            host = self._nodes[(origin, "")]
            if in_scope or item is host:
                hide = self.scope_only_check.isChecked() and not in_scope
                self.tree.setRowHidden(host.row(), QModelIndex(), hide)
        return item

    def _in_scope(self, origin: str, prefix: str) -> bool:
        scheme, host, port = _origin_parts(origin)
        return self.session.scope.contains(scheme, host, port, prefix or "/")

    def _style(self, item: QStandardItem) -> bool:
        origin, prefix = item.data(NODE_ROLE)
        in_scope = self._in_scope(origin, prefix)
        font = QFont(item.font())
        font.setBold(in_scope and self.session.scope.is_defined)
        item.setFont(font)
        item.setData(None if in_scope else QBrush(_OUT_OF_SCOPE), Qt.ItemDataRole.ForegroundRole)
        return in_scope

    def _restyle(self, *_args) -> None:
        origins_in_scope = {
            origin for (origin, _), item in self._nodes.items() if self._style(item)
        }
        root = self.tree_model.invisibleRootItem()
        scope_only = self.scope_only_check.isChecked()
        for row in range(root.rowCount()):
            origin, _ = root.child(row).data(NODE_ROLE)
            self.tree.setRowHidden(
                row, QModelIndex(), scope_only and origin not in origins_in_scope
            )

    def _selected_node(self) -> tuple[str, str] | None:
        index = self.tree.currentIndex()
        return index.data(NODE_ROLE) if index.isValid() else None

    def _on_node_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        node = current.data(NODE_ROLE) if current.isValid() else None
        self.flows.set_prefix(node or ("", ""))

    def _show_context_menu(self, pos: QPoint) -> None:
        index = self.tree.indexAt(pos)
        if not index.isValid():
            return
        origin, prefix = index.data(NODE_ROLE)
        url = origin + (prefix or "/")
        menu = QMenu(self)
        menu.addAction("Add host to scope", lambda: self._include(url, False))
        if prefix:
            menu.addAction("Add this branch to scope", lambda: self._include(url, True))
        menu.addAction("Exclude branch from scope", lambda: self._exclude(url, bool(prefix)))
        menu.addSeparator()
        menu.addAction("Copy URL", lambda: QGuiApplication.clipboard().setText(url))
        menu.addAction("Delete branch from history", lambda: self._delete_branch(origin, prefix))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _include(self, url: str, include_path: bool) -> None:
        rule = ScopeRule.for_url(url, include_path=include_path)
        self.session.set_scope(self.session.scope.with_include(rule))

    def _exclude(self, url: str, include_path: bool) -> None:
        rule = ScopeRule.for_url(url, include_path=include_path)
        self.session.set_scope(self.session.scope.with_exclude(rule))

    def _delete_branch(self, origin: str, prefix: str) -> None:
        ids = []
        for summary in self.history_model.all_summaries():
            path = summary.path.split("?", 1)[0]
            in_origin = summary.url[: len(summary.url) - len(summary.path)] == origin
            if in_origin and (not prefix or path == prefix or path.startswith(prefix + "/")):
                ids.append(summary.id)
        if ids:
            self.session.delete(ids)


class ScopeRuleDialog(QDialog):
    def __init__(self, rule: ScopeRule | None = None, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Scope rule")
        rule = rule or ScopeRule(host="")
        self.enabled_check = QCheckBox("Enabled", checked=rule.enabled)
        self.scheme_combo = QComboBox()
        self.scheme_combo.addItems(["any", "http", "https"])
        self.scheme_combo.setCurrentText(rule.scheme)
        self.host_edit = QLineEdit(rule.host, placeholderText=r"(.*\.)?example\.com")
        self.port_edit = QLineEdit(
            "" if rule.port is None else str(rule.port), placeholderText="any"
        )
        self.path_edit = QLineEdit(rule.path, placeholderText=r"^/api/   (empty = any path)")
        self.error_label = QLabel()
        self.error_label.setStyleSheet("color: #d9534f;")

        form = QFormLayout()
        form.addRow("", self.enabled_check)
        form.addRow("Protocol:", self.scheme_combo)
        form.addRow("Host (regex, full match):", self.host_edit)
        form.addRow("Port:", self.port_edit)
        form.addRow("Path (regex, from start):", self.path_edit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self.error_label)
        layout.addWidget(buttons)
        self.resize(480, self.sizeHint().height())

    def rule(self) -> ScopeRule:
        port_text = self.port_edit.text().strip()
        if port_text and not port_text.isdigit():
            raise ValueError(f"Invalid port: {port_text}")
        return ScopeRule(
            host=self.host_edit.text().strip(),
            scheme=self.scheme_combo.currentText(),
            port=int(port_text) if port_text else None,
            path=self.path_edit.text().strip(),
            enabled=self.enabled_check.isChecked(),
        )

    def accept(self) -> None:
        try:
            rule = self.rule()
        except ValueError as exc:
            self.error_label.setText(str(exc))
            return
        if error := rule.validate():
            self.error_label.setText(error)
            return
        super().accept()


class RuleTable(QWidget):
    """Editable list of scope rules for one side (include or exclude)."""

    _HEADERS = ("Enabled", "Protocol", "Host", "Port", "Path")

    def __init__(self, session: Session, side: str, parent=None) -> None:
        super().__init__(parent)
        self.session = session
        self.side = side
        self.table = QTableWidget(0, len(self._HEADERS))
        self.table.setHorizontalHeaderLabels(self._HEADERS)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        self.add_button = QPushButton("Add...")
        self.add_url_button = QPushButton("Add from URL...")
        self.edit_button = QPushButton("Edit...")
        self.remove_button = QPushButton("Remove")
        buttons = QVBoxLayout()
        for button in (self.add_button, self.add_url_button, self.edit_button, self.remove_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout = QHBoxLayout(self)
        layout.addLayout(buttons)
        layout.addWidget(self.table, 1)

        self.add_button.clicked.connect(self._add)
        self.add_url_button.clicked.connect(self._add_from_url)
        self.edit_button.clicked.connect(self._edit)
        self.remove_button.clicked.connect(self._remove)
        self.table.itemChanged.connect(self._on_item_changed)
        self.table.doubleClicked.connect(self._edit)
        session.scope_changed.connect(self.reload)
        self.reload()

    @property
    def rules(self) -> tuple[ScopeRule, ...]:
        return getattr(self.session.scope, self.side)

    def _set_rules(self, rules: tuple[ScopeRule, ...]) -> None:
        self.session.set_scope(replace(self.session.scope, **{self.side: rules}))

    def reload(self, *_args) -> None:
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        for rule in self.rules:
            row = self.table.rowCount()
            self.table.insertRow(row)
            enabled = QTableWidgetItem()
            enabled.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            enabled.setCheckState(
                Qt.CheckState.Checked if rule.enabled else Qt.CheckState.Unchecked
            )
            self.table.setItem(row, 0, enabled)
            for column, value in enumerate(
                (rule.scheme, rule.host, "any" if rule.port is None else str(rule.port), rule.path),
                start=1,
            ):
                self.table.setItem(row, column, QTableWidgetItem(value))
        self.table.blockSignals(False)

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        rules = list(self.rules)
        rules[item.row()] = replace(
            rules[item.row()], enabled=item.checkState() == Qt.CheckState.Checked
        )
        self._set_rules(tuple(rules))

    def _add(self) -> None:
        dialog = ScopeRuleDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._set_rules((*self.rules, dialog.rule()))

    def _add_from_url(self) -> None:
        url, ok = QInputDialog.getText(self, "Add from URL", "URL (host and optional path):")
        url = url.strip()
        if not ok or not url:
            return
        if "://" not in url:
            url = "https://" + url
        rule = ScopeRule.for_url(url, include_path=True)
        if error := rule.validate():
            QMessageBox.warning(self, "Scope", error)
            return
        self._set_rules((*self.rules, rule))

    def _edit(self, *_args) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        dialog = ScopeRuleDialog(self.rules[row], parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            rules = list(self.rules)
            rules[row] = dialog.rule()
            self._set_rules(tuple(rules))

    def _remove(self) -> None:
        rows = {index.row() for index in self.table.selectionModel().selectedRows()}
        if rows:
            self._set_rules(tuple(r for i, r in enumerate(self.rules) if i not in rows))


class ScopeView(QWidget):
    def __init__(self, session: Session, parent=None) -> None:
        super().__init__(parent)
        self.session = session
        self.include_table = RuleTable(session, "include")
        self.exclude_table = RuleTable(session, "exclude")
        include_box = QGroupBox("Include in scope")
        QVBoxLayout(include_box).addWidget(self.include_table)
        exclude_box = QGroupBox("Exclude from scope")
        QVBoxLayout(exclude_box).addWidget(self.exclude_table)

        hint = QLabel(
            "With no enabled include rule, everything counts as in scope. Exclude rules always win."
        )
        hint.setWordWrap(True)
        self.skip_out_of_scope_check = QCheckBox(
            "Don't record out-of-scope traffic in the HTTP history"
        )

        layout = QVBoxLayout(self)
        layout.addWidget(hint)
        layout.addWidget(include_box, 1)
        layout.addWidget(exclude_box, 1)
        layout.addWidget(self.skip_out_of_scope_check)

        self.skip_out_of_scope_check.toggled.connect(
            lambda skip: session.set_log_out_of_scope(not skip)
        )
        session.project_changed.connect(self._load_options)
        self._load_options()

    def _load_options(self) -> None:
        self.skip_out_of_scope_check.blockSignals(True)
        self.skip_out_of_scope_check.setChecked(not self.session.log_out_of_scope)
        self.skip_out_of_scope_check.blockSignals(False)


class TargetTab(QWidget):
    def __init__(self, session: Session, model: HistoryModel, parent=None) -> None:
        super().__init__(parent)
        self.site_map = SiteMapView(session, model)
        self.scope_view = ScopeView(session)
        self.inner_tabs = QTabWidget()
        self.inner_tabs.addTab(self.site_map, "Site map")
        self.inner_tabs.addTab(self.scope_view, "Scope")
        layout = QVBoxLayout(self)
        layout.addWidget(self.inner_tabs)
