from PySide6.QtCore import QObject, Signal

from hastavex.core.intercept import InterceptedMessage
from hastavex.core.models import FlowRecord


class QtProxyBridge(QObject):
    """Implements ``ProxyListener`` by re-emitting proxy-thread callbacks as queued Qt signals."""

    started = Signal(str)
    stopped = Signal(str)
    flow_updated = Signal(object)
    intercepted = Signal(object)

    def on_started(self, address: str) -> None:
        self.started.emit(address)

    def on_stopped(self, error: str | None) -> None:
        self.stopped.emit(error or "")

    def on_flow(self, record: FlowRecord) -> None:
        self.flow_updated.emit(record)

    def on_intercept(self, message: InterceptedMessage) -> None:
        self.intercepted.emit(message)
