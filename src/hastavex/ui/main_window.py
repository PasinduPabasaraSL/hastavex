from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (
    QLabel,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hastavex import APP_NAME, __version__
from hastavex.ui.proxy_tab import ProxyTab

TOOL_TABS = (
    "Dashboard",
    "Proxy",
    "Repeater",
    "Intruder",
    "Decoder",
    "Comparer",
    "Settings",
)


def _placeholder(name: str) -> QWidget:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    label = QLabel(f"{name} - coming soon")
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    layout.addWidget(label)
    return widget


class MainWindow(QMainWindow):
    def __init__(self, autostart_proxy: bool = True) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.resize(1280, 800)

        self.proxy_tab = ProxyTab()
        self.proxy_status = QLabel("Proxy stopped")
        self.proxy_tab.status_changed.connect(self.proxy_status.setText)
        self.proxy_tab.attention_requested.connect(self._show_proxy_tab)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for name in TOOL_TABS:
            widget = self.proxy_tab if name == "Proxy" else _placeholder(name)
            self.tabs.addTab(widget, name)
        self.tabs.setCurrentWidget(self.proxy_tab)
        self.setCentralWidget(self.tabs)

        self._build_menus()
        self.statusBar().addPermanentWidget(self.proxy_status)
        self.statusBar().showMessage("Ready")

        if autostart_proxy:
            QTimer.singleShot(0, self.proxy_tab.start_proxy)

    def _build_menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")

        new_project = QAction("&New Project", self, shortcut=QKeySequence.StandardKey.New)
        open_project = QAction("&Open Project...", self, shortcut=QKeySequence.StandardKey.Open)
        new_project.setEnabled(False)
        open_project.setEnabled(False)
        file_menu.addAction(new_project)
        file_menu.addAction(open_project)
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
        self.proxy_tab.shutdown()
        super().closeEvent(event)
