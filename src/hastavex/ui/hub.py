from PySide6.QtCore import QObject, Signal


class ToolHub(QObject):
    """App-wide "send to tool" requests, so any message view can reach the tool tabs."""

    send_to_decoder = Signal(bytes)
    send_to_comparer = Signal(str, bytes)
    """(label, data)"""


_hub: ToolHub | None = None


def hub() -> ToolHub:
    global _hub
    if _hub is None:
        _hub = ToolHub()
    return _hub
