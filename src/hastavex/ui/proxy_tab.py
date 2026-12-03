from dataclasses import replace
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.certs import DEFAULT_CONFDIR, ensure_ca
from hastavex.core.intercept import InterceptedMessage
from hastavex.core.proxy import ProxyService
from hastavex.core.scope import Scope
from hastavex.ui.history_model import HistoryModel
from hastavex.ui.history_view import HistoryView
from hastavex.ui.intercept_options import InterceptOptionsView, default_rules
from hastavex.ui.intercept_view import InterceptView
from hastavex.ui.proxy_bridge import QtProxyBridge
from hastavex.ui.session import Session

INTERCEPT_RULES_SETTING = "intercept_rules"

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
    attention_requested = Signal()

    def __init__(
        self,
        session: Session,
        history_model: HistoryModel,
        host: str = "127.0.0.1",
        port: int = 8080,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.session = session
        self.confdir: Path = DEFAULT_CONFDIR
        self._in_scope_only = False
        self.bridge = QtProxyBridge(self)
        self.service = ProxyService(self.bridge, host=host, port=port, confdir=self.confdir)

        self.state_label = QLabel("Proxy stopped")
        self.port_spin = QSpinBox(minimum=1, maximum=65535, value=port, prefix="Port ")
        self.toggle_button = QPushButton("Start")
        self.ca_button = QPushButton("Export CA certificate...")
        toolbar = QHBoxLayout()
        toolbar.addWidget(self.state_label)
        toolbar.addWidget(self.port_spin)
        toolbar.addWidget(self.toggle_button)
        toolbar.addStretch(1)
        toolbar.addWidget(self.ca_button)

        self.intercept_view = InterceptView(self.service)
        self.history_view = HistoryView(session, history_model)
        self.options_view = InterceptOptionsView()
        self.inner_tabs = QTabWidget()
        self.inner_tabs.addTab(self.intercept_view, "Intercept")
        self.inner_tabs.addTab(self.history_view, "HTTP history")
        self.inner_tabs.addTab(self.options_view, "Options")
        self.inner_tabs.setCurrentWidget(self.history_view)

        layout = QVBoxLayout(self)
        layout.addLayout(toolbar)
        layout.addWidget(self.inner_tabs)

        self.bridge.started.connect(self._on_started)
        self.bridge.stopped.connect(self._on_stopped)
        self.bridge.flow_updated.connect(session.record_flow)
        self.bridge.intercepted.connect(self._on_intercepted)
        self.toggle_button.clicked.connect(self._toggle_proxy)
        self.ca_button.clicked.connect(self.export_ca_certificate)
        self.intercept_view.requests_toggled.connect(self._on_requests_toggled)
        self.intercept_view.responses_toggled.connect(self._on_responses_toggled)
        self.intercept_view.queue_changed.connect(self._on_queue_changed)
        self.options_view.rules_changed.connect(self._on_rules_changed)
        session.scope_changed.connect(self._on_scope_changed)
        session.project_changed.connect(self._load_project_rules)
        self._load_project_rules()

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

    def shutdown(self) -> None:
        self.stop_proxy(wait=True)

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
        self.intercept_view.discard_all()
        self.toggle_button.setText("Start")
        self.toggle_button.setEnabled(True)
        self.port_spin.setEnabled(True)
        message = f"Proxy failed: {error}" if error else "Proxy stopped"
        self.state_label.setText("Proxy failed" if error else "Proxy stopped")
        self.status_changed.emit(message)
        if error:
            QMessageBox.warning(self, "Proxy error", error)

    def _update_settings(self, **changes) -> None:
        self.service.set_intercept_settings(replace(self.service.intercept_settings, **changes))

    def _on_requests_toggled(self, on: bool) -> None:
        self._update_settings(requests=on)
        if not on:
            self.intercept_view.release_phase("request")

    def _on_responses_toggled(self, on: bool) -> None:
        self._update_settings(responses=on)
        if not on:
            self.intercept_view.release_phase("response")

    def _apply_rules(self, rules: dict) -> None:
        self._in_scope_only = rules.get("in_scope_only", False)
        settings = self.service.intercept_settings.with_rules(rules)
        scope = self.session.scope if self._in_scope_only else None
        self.service.set_intercept_settings(replace(settings, scope=scope))

    def _on_rules_changed(self, rules: dict) -> None:
        self._apply_rules(rules)
        self.session.set_setting(INTERCEPT_RULES_SETTING, rules)

    def _load_project_rules(self) -> None:
        rules = default_rules() | self.session.get_setting(INTERCEPT_RULES_SETTING, {})
        self.options_view.load(rules)
        self._apply_rules(rules)

    def _on_scope_changed(self, scope: Scope) -> None:
        if self._in_scope_only:
            self._update_settings(scope=scope)

    def _on_intercepted(self, message: InterceptedMessage) -> None:
        settings = self.service.intercept_settings
        still_enabled = settings.requests if message.phase == "request" else settings.responses
        if not still_enabled:
            self.service.forward(message.flow_id)
            return
        self.intercept_view.add_message(message)
        self.inner_tabs.setCurrentWidget(self.intercept_view)
        self.attention_requested.emit()

    def _on_queue_changed(self, count: int) -> None:
        index = self.inner_tabs.indexOf(self.intercept_view)
        self.inner_tabs.setTabText(index, f"Intercept ({count})" if count else "Intercept")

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
