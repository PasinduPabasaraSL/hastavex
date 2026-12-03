from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from PySide6.QtCore import QItemSelection, QModelIndex, QSortFilterProxyModel, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.certs import DEFAULT_CONFDIR, ensure_ca
from hastavex.core.models import FlowRecord
from hastavex.core.proxy import ProxyService
from hastavex.ui.history_model import FLOW_ROLE, Column, HistoryModel
from hastavex.ui.proxy_bridge import QtProxyBridge
from hastavex.ui.widgets.message_view import MessageView

CA_INSTRUCTIONS = """\
<p>CA certificate saved to:<br><code>{path}</code></p>
<p><b>Firefox:</b> Settings &rarr; Privacy &amp; Security &rarr; Certificates &rarr;
View Certificates &rarr; Authorities &rarr; Import, then tick
"Trust this CA to identify websites".</p>
<p><b>Chrome / system (Debian, Ubuntu):</b> copy it as a <code>.crt</code> file to
<code>/usr/local/share/ca-certificates/</code> and run
<code>sudo update-ca-certificates</code>.</p>
<p>Keep this file private: anyone holding the matching key can intercept your traffic.</p>
"""


class ProxyTab(QWidget):
    status_changed = Signal(str)

    def __init__(self, host: str = "127.0.0.1", port: int = 8080, parent=None) -> None:
        super().__init__(parent)
        self.confdir: Path = DEFAULT_CONFDIR
        self.bridge = QtProxyBridge(self)
        self.service = ProxyService(self.bridge, host=host, port=port, confdir=self.confdir)
        self._selected_id: str | None = None
        self._follow_tail = True

        self.history = HistoryModel(self)
        self.filtered = QSortFilterProxyModel(self)
        self.filtered.setSourceModel(self.history)
        self.filtered.setSortRole(Qt.ItemDataRole.UserRole)
        self.filtered.setFilterKeyColumn(-1)
        self.filtered.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

        self._build_ui(port)
        self._connect_signals()

    def _build_ui(self, port: int) -> None:
        self.state_label = QLabel("Proxy stopped")
        self.port_spin = QSpinBox(minimum=1, maximum=65535, value=port, prefix="Port ")
        self.toggle_button = QPushButton("Start")
        self.clear_button = QPushButton("Clear history")
        self.ca_button = QPushButton("Export CA certificate...")
        self.filter_edit = QLineEdit(placeholderText="Filter (host, URL, status, MIME...)")
        self.filter_edit.setClearButtonEnabled(True)

        toolbar = QHBoxLayout()
        toolbar.addWidget(self.state_label)
        toolbar.addWidget(self.port_spin)
        toolbar.addWidget(self.toggle_button)
        toolbar.addSpacing(16)
        toolbar.addWidget(self.filter_edit, 1)
        toolbar.addWidget(self.clear_button)
        toolbar.addWidget(self.ca_button)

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
        for column, width in (
            (Column.SEQ, 60),
            (Column.HOST, 260),
            (Column.METHOD, 70),
            (Column.STATUS, 60),
            (Column.LENGTH, 80),
            (Column.MIME, 140),
            (Column.TIME, 80),
            (Column.STARTED, 80),
        ):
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

    def _connect_signals(self) -> None:
        self.bridge.started.connect(self._on_started)
        self.bridge.stopped.connect(self._on_stopped)
        self.bridge.flow_updated.connect(self._on_flow)

        self.toggle_button.clicked.connect(self._toggle_proxy)
        self.clear_button.clicked.connect(self._clear_history)
        self.ca_button.clicked.connect(self.export_ca_certificate)
        self.filter_edit.textChanged.connect(self.filtered.setFilterFixedString)
        self.table.selectionModel().selectionChanged.connect(self._on_selection_changed)
        self.filtered.rowsAboutToBeInserted.connect(self._remember_scroll_position)
        self.filtered.rowsInserted.connect(self._scroll_if_following)

    def start_proxy(self) -> None:
        if self.service.is_running:
            return
        self.service.port = self.port_spin.value()
        self._set_transitioning(f"Starting proxy on port {self.service.port}...")
        self.service.start()

    def stop_proxy(self, wait: bool = False) -> None:
        if not self.service.is_running:
            return
        self._set_transitioning("Stopping proxy...")
        self.service.stop(timeout=5.0 if wait else 0)

    def _toggle_proxy(self) -> None:
        if self.service.is_running:
            self.stop_proxy()
        else:
            self.start_proxy()

    def _set_transitioning(self, message: str) -> None:
        self.toggle_button.setEnabled(False)
        self.port_spin.setEnabled(False)
        self.state_label.setText(message)
        self.status_changed.emit(message)

    def _on_started(self, address: str) -> None:
        self.toggle_button.setText("Stop")
        self.toggle_button.setEnabled(True)
        message = f"Proxy listening on {address}"
        self.state_label.setText(message)
        self.status_changed.emit(message)

    def _on_stopped(self, error: str) -> None:
        self.toggle_button.setText("Start")
        self.toggle_button.setEnabled(True)
        self.port_spin.setEnabled(True)
        message = f"Proxy failed: {error}" if error else "Proxy stopped"
        self.state_label.setText("Proxy failed" if error else "Proxy stopped")
        self.status_changed.emit(message)
        if error:
            QMessageBox.warning(self, "Proxy error", error)

    def _on_flow(self, record: FlowRecord) -> None:
        self.history.upsert(record)
        if record.id == self._selected_id:
            self._show_record(record)

    def _clear_history(self) -> None:
        self.history.clear()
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

    def export_ca_certificate(self) -> None:
        try:
            pem_path = ensure_ca(self.confdir)
        except OSError as exc:
            QMessageBox.critical(self, "CA certificate", f"Could not create CA: {exc}")
            return

        target, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export CA certificate",
            str(Path.home() / "hastavex-ca-cert.pem"),
            "PEM certificate (*.pem *.crt);;DER certificate (*.der *.cer)",
        )
        if not target:
            return

        data = pem_path.read_bytes()
        if selected_filter.startswith("DER"):
            data = x509.load_pem_x509_certificate(data).public_bytes(Encoding.DER)
        try:
            Path(target).write_bytes(data)
        except OSError as exc:
            QMessageBox.critical(self, "CA certificate", f"Could not save file: {exc}")
            return
        QMessageBox.information(self, "CA certificate", CA_INSTRUCTIONS.format(path=target))

    def shutdown(self) -> None:
        self.stop_proxy(wait=True)
