from typing import Any

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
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


def _split_list(text: str) -> list[str]:
    items = text.replace(";", ",").split(",")
    return [item.strip().lstrip(".") for item in items if item.strip()]


def default_rules() -> dict[str, Any]:
    return {
        "host_regex": "",
        "methods": [],
        "skip_extensions": sorted(STATIC_EXTENSIONS),
        "in_scope_only": False,
    }


class InterceptOptionsView(QWidget):
    """Rules that decide which messages get intercepted."""

    rules_changed = Signal(dict)
    """Keys: host_regex, methods, skip_extensions, in_scope_only."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.scope_check = QCheckBox("Only intercept in-scope items (see Target > Scope)")
        self.host_edit = QLineEdit(placeholderText=r"e.g. (^|\.)example\.com$  (empty = all)")
        self.methods_edit = QLineEdit(placeholderText="e.g. POST, PUT   (empty = all methods)")
        self.extensions_edit = QLineEdit()
        self.apply_button = QPushButton("Apply")
        self.reset_button = QPushButton("Reset to defaults")
        self.status_label = QLabel()

        form = QFormLayout()
        form.addRow("", self.scope_check)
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
        self.scope_check.toggled.connect(self.apply)
        for edit in (self.host_edit, self.methods_edit, self.extensions_edit):
            edit.returnPressed.connect(self.apply)
        self.host_edit.textChanged.connect(self._validate_host)
        self.load(default_rules())

    def _validate_host(self, text: str) -> bool:
        error = validate_regex(text) if text else None
        self.host_edit.setStyleSheet("border: 1px solid #d9534f;" if error else "")
        self.status_label.setText(f"Invalid regex: {error}" if error else "")
        return error is None

    def load(self, rules: dict[str, Any]) -> None:
        """Show ``rules`` without emitting ``rules_changed``."""
        rules = default_rules() | rules
        self.scope_check.blockSignals(True)
        self.scope_check.setChecked(rules["in_scope_only"])
        self.scope_check.blockSignals(False)
        self.host_edit.setText(rules["host_regex"])
        self.methods_edit.setText(", ".join(rules["methods"]))
        self.extensions_edit.setText(", ".join(rules["skip_extensions"]))
        self.status_label.clear()

    def current_rules(self) -> dict[str, Any]:
        return {
            "host_regex": self.host_edit.text().strip(),
            "methods": sorted({m.upper() for m in _split_list(self.methods_edit.text())}),
            "skip_extensions": sorted(
                {e.lower() for e in _split_list(self.extensions_edit.text())}
            ),
            "in_scope_only": self.scope_check.isChecked(),
        }

    def apply(self) -> None:
        if not self._validate_host(self.host_edit.text().strip()):
            return
        self.rules_changed.emit(self.current_rules())
        self.status_label.setText("Rules applied.")

    def reset(self) -> None:
        self.load(default_rules())
        self.apply()
