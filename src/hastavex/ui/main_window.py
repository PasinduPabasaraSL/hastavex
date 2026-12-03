from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (
    QFileDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hastavex import APP_NAME, __version__
from hastavex.core.importexport import ImportFailed
from hastavex.core.models import FlowRecord
from hastavex.core.storage import PROJECT_SUFFIX, ProjectError
from hastavex.ui.comparer_tab import ComparerTab
from hastavex.ui.decoder_tab import DecoderTab
from hastavex.ui.history_model import HistoryModel
from hastavex.ui.hub import hub
from hastavex.ui.intruder_tab import IntruderTab
from hastavex.ui.proxy_tab import ProxyTab
from hastavex.ui.repeater_tab import RepeaterTab
from hastavex.ui.session import Session
from hastavex.ui.target_tab import TargetTab

TOOL_TABS = (
    "Dashboard",
    "Target",
    "Proxy",
    "Repeater",
    "Intruder",
    "Decoder",
    "Comparer",
    "Settings",
)
PROJECT_FILTER = f"Hastavex project (*{PROJECT_SUFFIX})"
IMPORT_FORMATS = {
    "har": ("HAR file...", "HAR files (*.har *.json)"),
    "mitmproxy": ("mitmproxy flows...", "mitmproxy flows (*.mitm *.flows *.dump);;All files (*)"),
    "burp": ("Burp Suite items (XML)...", "Burp XML (*.xml);;All files (*)"),
}


def _placeholder(name: str) -> QWidget:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    label = QLabel(f"{name} - coming soon")
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    layout.addWidget(label)
    return widget


class MainWindow(QMainWindow):
    def __init__(self, autostart_proxy: bool = True, session: Session | None = None) -> None:
        super().__init__()
        self.resize(1280, 800)
        self.ask_before_discarding = True

        self.session = session or Session(parent=self)
        self.history_model = HistoryModel(self.session, self)
        self.target_tab = TargetTab(self.session, self.history_model)
        self.proxy_tab = ProxyTab(self.session, self.history_model)
        self.repeater_tab = RepeaterTab(self.session)
        self.intruder_tab = IntruderTab(self.session)
        self.decoder_tab = DecoderTab()
        self.comparer_tab = ComparerTab()
        hub().send_to_decoder.connect(self.send_to_decoder)
        hub().send_to_comparer.connect(self.send_to_comparer)
        self.proxy_status = QLabel("Proxy stopped")
        self.project_label = QLabel()
        self.proxy_tab.status_changed.connect(self.proxy_status.setText)
        self.proxy_tab.attention_requested.connect(self._show_proxy_tab)
        self.session.project_changed.connect(self._update_title)
        for view in (self.proxy_tab.history_view, self.target_tab.site_map.flows):
            view.send_to_repeater.connect(self.send_to_repeater)
            view.send_to_intruder.connect(self.send_to_intruder)
        self.proxy_tab.intercept_view.send_to_repeater.connect(self.send_to_repeater)
        self.proxy_tab.intercept_view.send_to_intruder.connect(self.send_to_intruder)

        built = {
            "Target": self.target_tab,
            "Proxy": self.proxy_tab,
            "Repeater": self.repeater_tab,
            "Intruder": self.intruder_tab,
            "Decoder": self.decoder_tab,
            "Comparer": self.comparer_tab,
        }
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for name in TOOL_TABS:
            self.tabs.addTab(built.get(name) or _placeholder(name), name)
        self.tabs.setCurrentWidget(self.proxy_tab)
        self.setCentralWidget(self.tabs)

        self._build_menus()
        self.statusBar().addPermanentWidget(self.project_label)
        self.statusBar().addPermanentWidget(self.proxy_status)
        self.statusBar().showMessage("Ready")
        self._update_title()

        if autostart_proxy:
            QTimer.singleShot(0, self.proxy_tab.start_proxy)

    def _build_menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        for label, shortcut, slot in (
            ("&New Project", QKeySequence.StandardKey.New, self.new_project),
            ("&Open Project...", QKeySequence.StandardKey.Open, self.open_project),
            ("Save Project &As...", QKeySequence.StandardKey.SaveAs, self.save_project_as),
        ):
            action = QAction(label, self, shortcut=shortcut)
            action.triggered.connect(slot)
            file_menu.addAction(action)
        file_menu.addSeparator()

        import_menu = file_menu.addMenu("&Import")
        for kind, (label, _) in IMPORT_FORMATS.items():
            import_menu.addAction(label, lambda k=kind: self.import_traffic(k))
        export_menu = file_menu.addMenu("&Export")
        export_menu.addAction("HTTP history as HAR...", self.export_har)
        file_menu.addSeparator()

        quit_action = QAction("&Quit", self, shortcut=QKeySequence.StandardKey.Quit)
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        proxy_menu = self.menuBar().addMenu("&Proxy")
        export_ca = QAction("Export &CA Certificate...", self)
        export_ca.triggered.connect(self.proxy_tab.export_ca_certificate)
        proxy_menu.addAction(export_ca)

        help_menu = self.menuBar().addMenu("&Help")
        about_action = QAction("&About", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

    def _update_title(self) -> None:
        store = self.session.store
        self.setWindowTitle(f"{self.session.project_name} - {APP_NAME} {__version__}")
        if store.temporary:
            self.project_label.setText("Temporary project (not saved)")
            self.project_label.setToolTip("Use File > Save Project As... to keep this data")
        else:
            self.project_label.setText(f"Project: {store.path.name} (saved automatically)")
            self.project_label.setToolTip(str(store.path))

    # ------------------------------------------------------------------ projects

    def _confirm_discard(self) -> bool:
        """Offer to save a temporary project with data. False means the user cancelled."""
        if not self.ask_before_discarding or not self.session.has_unsaved_temporary_data:
            return True
        answer = QMessageBox.question(
            self,
            "Unsaved temporary project",
            "The temporary project contains traffic that will be lost. Save it first?",
            QMessageBox.StandardButton.Save
            | QMessageBox.StandardButton.Discard
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Save,
        )
        if answer == QMessageBox.StandardButton.Save:
            return self.save_project_as()
        return answer == QMessageBox.StandardButton.Discard

    def new_project(self) -> None:
        if self._confirm_discard():
            self.session.new_project()
            self.statusBar().showMessage("Started a new temporary project", 5000)

    def open_project(self, path: Path | None = None) -> None:
        if not self._confirm_discard():
            return
        if path is None:
            name, _ = QFileDialog.getOpenFileName(
                self, "Open project", str(Path.home()), PROJECT_FILTER
            )
            if not name:
                return
            path = Path(name)
        try:
            self.session.open_project(path)
        except ProjectError as exc:
            QMessageBox.critical(self, "Open project", str(exc))
            return
        self.statusBar().showMessage(f"Opened {path.name}", 5000)

    def save_project_as(self, path: Path | None = None) -> bool:
        if path is None:
            default = (
                Path.home()
                / f"{self.session.project_name.replace(' ', '-').lower()}{PROJECT_SUFFIX}"
            )
            name, _ = QFileDialog.getSaveFileName(
                self, "Save project as", str(default), PROJECT_FILTER
            )
            if not name:
                return False
            path = Path(name)
        if path.suffix != PROJECT_SUFFIX:
            path = path.with_suffix(PROJECT_SUFFIX)
        try:
            self.session.save_as(path)
        except (OSError, ProjectError) as exc:
            QMessageBox.critical(self, "Save project", f"Could not save project: {exc}")
            return False
        self.statusBar().showMessage(f"Saved to {path}", 5000)
        return True

    def import_traffic(self, kind: str, path: Path | None = None) -> None:
        label, file_filter = IMPORT_FORMATS[kind]
        if path is None:
            name, _ = QFileDialog.getOpenFileName(
                self, f"Import {label.rstrip('.')}", str(Path.home()), file_filter
            )
            if not name:
                return
            path = Path(name)
        try:
            count = self.session.import_file(kind, path)
        except ImportFailed as exc:
            QMessageBox.critical(self, "Import", str(exc))
            return
        self.statusBar().showMessage(f"Imported {count} items from {path.name}", 5000)

    def export_har(self, path: Path | None = None) -> None:
        if path is None:
            name, _ = QFileDialog.getSaveFileName(
                self, "Export HAR", str(Path.home() / "hastavex-history.har"), "HAR files (*.har)"
            )
            if not name:
                return
            path = Path(name)
        try:
            count = self.session.export_har(path)
        except OSError as exc:
            QMessageBox.critical(self, "Export", f"Could not write file: {exc}")
            return
        self.statusBar().showMessage(f"Exported {count} items to {path.name}", 5000)

    # ------------------------------------------------------------------ tools

    def send_to_repeater(self, record: FlowRecord, text: str | None = None) -> None:
        page = self.repeater_tab.open_record(record, text)
        name = self.repeater_tab.tabs.tabText(self.repeater_tab.tabs.indexOf(page))
        self.statusBar().showMessage(
            f"Sent {record.request.method} {record.request.url} to Repeater tab {name}", 5000
        )

    def send_to_intruder(self, record: FlowRecord) -> None:
        self.intruder_tab.load_record(record)
        self.tabs.setCurrentWidget(self.intruder_tab)
        self.statusBar().showMessage(
            f"Sent {record.request.method} {record.request.url} to Intruder", 5000
        )

    def send_to_decoder(self, data: bytes) -> None:
        self.decoder_tab.receive(data)
        self.tabs.setCurrentWidget(self.decoder_tab)

    def send_to_comparer(self, label: str, data: bytes) -> None:
        item = self.comparer_tab.add_item(label, data)
        self.statusBar().showMessage(f"Added item #{item.number} to Comparer", 5000)

    # ------------------------------------------------------------------ misc

    def _show_proxy_tab(self) -> None:
        self.tabs.setCurrentWidget(self.proxy_tab)

    def _show_about(self) -> None:
        QMessageBox.about(
            self,
            f"About {APP_NAME}",
            f"<b>{APP_NAME}</b> {__version__}<br>"
            "Open-source web security testing toolkit.<br><br>"
            "Use only against systems you are authorized to test.",
        )

    def closeEvent(self, event: QCloseEvent) -> None:
        if not self._confirm_discard():
            event.ignore()
            return
        if not self.session.closed:
            hub().send_to_decoder.disconnect(self.send_to_decoder)
            hub().send_to_comparer.disconnect(self.send_to_comparer)
        self.proxy_tab.shutdown()
        self.repeater_tab.shutdown()
        self.intruder_tab.shutdown()
        self.session.close()
        super().closeEvent(event)
