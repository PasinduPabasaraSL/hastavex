from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from hastavex.core.intercept import STATIC_EXTENSIONS, validate_regex


def _split_list(text: str) -> frozenset[str]:
    return frozenset(
        item.strip().lstrip(".") for item in text.replace(";", ",").split(",") if item.strip()
    )


class InterceptOptionsView(QWidget):
    """Rules that decide which messages get intercepted."""

    rules_changed = Signal(str, frozenset, frozenset)  # host regex, methods, skipped extensions

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.host_edit = QLineEdit(
            placeholderText=r"e.g. (^|\.)example\.com$   (empty = all hosts)"
        )
        self.methods_edit = QLineEdit(placeholderText="e.g. POST, PUT   (empty = all methods)")
        self.extensions_edit = QLineEdit(", ".join(sorted(STATIC_EXTENSIONS)))
        self.apply_button = QPushButton("Apply")
        self.reset_button = QPushButton("Reset to defaults")
        self.status_label = QLabel()

        form = QFormLayout()
        form.addRow("Only hosts matching (regex):", self.host_edit)
        form.addRow("Only methods:", self.methods_edit)
        form.addRow("Skip file extensions:", self.extensions_edit)

        buttons = QHBoxLayout()
        buttons.addWidget(self.apply_button)
        buttons.addWidget(self.reset_button)
        buttons.addWidget(self.status_label, 1)

        group = QGroupBox("Intercept rules (apply to both requests and responses)")
        group_layout = QVBoxLayout(group)
        group_layout.addLayout(form)
        group_layout.addLayout(buttons)

        layout = QVBoxLayout(self)
        layout.addWidget(group)
        layout.addStretch(1)

        self.apply_button.clicked.connect(self.apply)
        self.reset_button.clicked.connect(self.reset)
        for edit in (self.host_edit, self.methods_edit, self.extensions_edit):
            edit.returnPressed.connect(self.apply)
        self.host_edit.textChanged.connect(self._validate_host)

    def _validate_host(self, text: str) -> bool:
        error = validate_regex(text) if text else None
        self.host_edit.setStyleSheet("border: 1px solid #d9534f;" if error else "")
        self.status_label.setText(f"Invalid regex: {error}" if error else "")
        return error is None

    def apply(self) -> None:
        host = self.host_edit.text().strip()
        if not self._validate_host(host):
            return
        methods = frozenset(m.upper() for m in _split_list(self.methods_edit.text()))
        extensions = frozenset(e.lower() for e in _split_list(self.extensions_edit.text()))
        self.rules_changed.emit(host, methods, extensions)
        self.status_label.setText("Rules applied.")

    def reset(self) -> None:
        self.host_edit.clear()
        self.methods_edit.clear()
        self.extensions_edit.setText(", ".join(sorted(STATIC_EXTENSIONS)))
        self.apply()
