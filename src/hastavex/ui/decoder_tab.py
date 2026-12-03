import json

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hastavex.core import jwt
from hastavex.core.codec import (
    TRANSFORMS,
    CodecError,
    apply,
    hex_decode,
    smart_decode,
    to_hex_view,
    transforms_of,
)

_ERROR_STYLE = "color: #d9534f;"
_KIND_PROMPTS = {"decode": "Decode as...", "encode": "Encode as...", "hash": "Hash..."}
_PANEL_HEIGHT = 140


def _mono() -> QPlainTextEdit:
    editor = QPlainTextEdit()
    editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    return editor


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


class DecoderPanel(QFrame):
    """One step of the chain: shows bytes as text or hex and picks the next transform."""

    edited = Signal(object)
    transform_chosen = Signal(object, str)
    smart_requested = Signal(object)

    def __init__(self, title: str, parent=None) -> None:
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.data = b""
        self._updating = False

        self.title_label = QLabel(f"<b>{title}</b>")
        self.text_radio = QRadioButton("Text", checked=True)
        self.hex_radio = QRadioButton("Hex")
        self._mode_group = QButtonGroup(self)
        self._mode_group.addButton(self.text_radio)
        self._mode_group.addButton(self.hex_radio)
        self.info_label = QLabel()
        self.editor = _mono()
        self.editor.setMinimumHeight(_PANEL_HEIGHT)

        self.combos: dict[str, QComboBox] = {}
        controls = QVBoxLayout()
        for kind, prompt in _KIND_PROMPTS.items():
            combo = QComboBox()
            combo.addItem(prompt, None)
            for transform in transforms_of(kind):
                combo.addItem(transform.label, transform.id)
            combo.activated.connect(lambda _i, c=combo: self._on_combo(c))
            controls.addWidget(combo)
            self.combos[kind] = combo
        self.smart_button = QPushButton("Smart decode")
        self.smart_button.setToolTip("Guess the encoding and keep decoding while it makes sense")
        self.copy_button = QPushButton("Copy")
        controls.addWidget(self.smart_button)
        controls.addWidget(self.copy_button)
        controls.addStretch(1)

        header = QHBoxLayout()
        header.addWidget(self.title_label)
        header.addStretch(1)
        header.addWidget(self.info_label)
        header.addWidget(self.text_radio)
        header.addWidget(self.hex_radio)

        layout = QGridLayout(self)
        layout.addLayout(header, 0, 0)
        layout.addWidget(self.editor, 1, 0)
        layout.addLayout(controls, 1, 1)

        self.editor.textChanged.connect(self._on_text_changed)
        self.hex_radio.toggled.connect(self._render)
        self.smart_button.clicked.connect(lambda: self.smart_requested.emit(self))
        self.copy_button.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(self.editor.toPlainText())
        )
        self._refresh_info()

    @property
    def hex_mode(self) -> bool:
        return self.hex_radio.isChecked()

    def set_title(self, title: str) -> None:
        self.title_label.setText(f"<b>{title}</b>")

    def set_data(self, data: bytes) -> None:
        """Show ``data``, switching to hex for binary and back to text for UTF-8."""
        self.data = data
        if data:
            self.hex_radio.blockSignals(True)
            (self.text_radio if _is_utf8(data) else self.hex_radio).setChecked(True)
            self.hex_radio.blockSignals(False)
        self._render()

    def set_error(self, message: str | None) -> None:
        self._refresh_info(message)

    def _render(self) -> None:
        self._updating = True
        try:
            if self.hex_mode:
                self.editor.setPlainText(to_hex_view(self.data))
            else:
                self.editor.setPlainText(self.data.decode("utf-8", "replace"))
        finally:
            self._updating = False
        self._refresh_info()

    def _on_text_changed(self) -> None:
        if self._updating:
            return
        text = self.editor.toPlainText()
        if self.hex_mode:
            try:
                self.data = hex_decode(text.encode())
            except ValueError:
                self._refresh_info("Invalid hex")
                return
        else:
            self.data = text.encode("utf-8")
        self._refresh_info()
        self.edited.emit(self)

    def _on_combo(self, combo: QComboBox) -> None:
        transform_id = combo.currentData()
        combo.setCurrentIndex(0)
        if transform_id:
            self.transform_chosen.emit(self, transform_id)

    def _refresh_info(self, error: str | None = None) -> None:
        if error:
            self.info_label.setText(error)
            self.info_label.setStyleSheet(_ERROR_STYLE)
        else:
            self.info_label.setText(f"{len(self.data):,} bytes")
            self.info_label.setStyleSheet("")


class DecoderView(QWidget):
    """Chain of panels: each panel's output is the next panel's input."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.panels: list[DecoderPanel] = []
        self.steps: list[str] = []
        """``steps[i]`` turns ``panels[i]`` into ``panels[i + 1]``."""

        self._container = QWidget()
        self._layout = QVBoxLayout(self._container)
        self._layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._container)
        self._scroll = scroll
        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(lambda: self.set_input(b""))

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Edit any panel; the panels below it update automatically."))
        bar.addStretch(1)
        bar.addWidget(self.clear_button)
        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(scroll)
        self._add_panel("Input")

    def set_input(self, data: bytes) -> None:
        self.steps = []
        self._truncate(1)
        self.panels[0].set_data(data)
        self.panels[0].set_error(None)

    def apply_chain(self, index: int, transform_ids: list[str]) -> None:
        self.steps = self.steps[:index] + transform_ids
        self._recompute(index)

    def output(self) -> bytes:
        return self.panels[-1].data

    def _add_panel(self, title: str) -> DecoderPanel:
        panel = DecoderPanel(title)
        panel.edited.connect(self._on_edited)
        panel.transform_chosen.connect(self._on_transform)
        panel.smart_requested.connect(self._on_smart)
        self._layout.insertWidget(self._layout.count() - 1, panel)
        self.panels.append(panel)
        return panel

    def _truncate(self, count: int) -> None:
        while len(self.panels) > count:
            self.panels.pop().deleteLater()

    def _recompute(self, start: int) -> None:
        index = start
        while index < len(self.steps):
            source = self.panels[index]
            transform_id = self.steps[index]
            try:
                output = apply(transform_id, source.data)
            except CodecError as exc:
                del self.steps[index:]
                self._truncate(index + 1)
                source.set_error(str(exc))
                return
            source.set_error(None)
            if index + 1 < len(self.panels):
                target = self.panels[index + 1]
            else:
                target = self._add_panel("")
            target.set_title(TRANSFORMS[transform_id].title)
            target.set_data(output)
            index += 1
        self._truncate(len(self.steps) + 1)
        last = self.panels[-1]
        self._scroll.ensureWidgetVisible(last)

    def _on_edited(self, panel: DecoderPanel) -> None:
        self._recompute(self.panels.index(panel))

    def _on_transform(self, panel: DecoderPanel, transform_id: str) -> None:
        self.apply_chain(self.panels.index(panel), [transform_id])

    def _on_smart(self, panel: DecoderPanel) -> None:
        steps = smart_decode(panel.data)
        if not steps:
            panel.set_error("No known encoding recognised")
            return
        self.apply_chain(self.panels.index(panel), [transform_id for transform_id, _ in steps])


class JwtView(QWidget):
    """Decode a JWT, edit header and payload, then re-sign or strip the signature."""

    ALGORITHMS = ("Keep original signature", "HS256", "HS384", "HS512", "none")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.token: jwt.Jwt | None = None
        self.token_edit = _mono()
        self.token_edit.setPlaceholderText("Paste a JWT (eyJ...) or an Authorization: Bearer value")
        self.header_edit = _mono()
        self.payload_edit = _mono()
        self.info_label = QLabel()
        self.info_label.setWordWrap(True)
        self.info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.algorithm_combo = QComboBox()
        self.algorithm_combo.addItems(self.ALGORITHMS)
        self.secret_edit = QLineEdit(placeholderText="HMAC secret")
        self.build_button = QPushButton("Build token")
        self.verify_button = QPushButton("Check secret")
        self.verify_button.setToolTip("Check whether the secret produced the pasted token")
        self.none_button = QPushButton('"alg: none" variants')
        self.none_button.setToolTip("Unsigned copies of the edited token, for none-algorithm tests")
        self.output_edit = _mono()
        self.output_edit.setReadOnly(True)
        self.status_label = QLabel()

        claims = QWidget()
        claims_layout = QHBoxLayout(claims)
        claims_layout.setContentsMargins(0, 0, 0, 0)
        for label, editor in (("Header", self.header_edit), ("Payload", self.payload_edit)):
            box = QVBoxLayout()
            box.addWidget(QLabel(f"<b>{label}</b>"))
            box.addWidget(editor)
            claims_layout.addLayout(box)

        form = QFormLayout()
        form.addRow("Signature:", self.algorithm_combo)
        form.addRow("Secret:", self.secret_edit)
        buttons = QHBoxLayout()
        for button in (self.build_button, self.verify_button, self.none_button):
            buttons.addWidget(button)
        buttons.addStretch(1)

        top = QWidget()
        top_layout = QVBoxLayout(top)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.addWidget(QLabel("<b>Token</b>"))
        top_layout.addWidget(self.token_edit)
        top_layout.addWidget(self.info_label)
        bottom = QWidget()
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.addLayout(form)
        bottom_layout.addLayout(buttons)
        bottom_layout.addWidget(self.status_label)
        bottom_layout.addWidget(QLabel("<b>Output</b>"))
        bottom_layout.addWidget(self.output_edit)

        splitter = QSplitter(Qt.Orientation.Vertical)
        for widget in (top, claims, bottom):
            splitter.addWidget(widget)
        layout = QVBoxLayout(self)
        layout.addWidget(splitter)

        self.token_edit.textChanged.connect(self._parse)
        self.build_button.clicked.connect(self.build)
        self.verify_button.clicked.connect(self.verify)
        self.none_button.clicked.connect(self.none_variants)

    def set_token(self, text: str) -> None:
        self.token_edit.setPlainText(text)

    def _parse(self) -> None:
        text = self.token_edit.toPlainText().strip()
        self.token = None
        if not text:
            self.info_label.clear()
            return
        try:
            self.token = jwt.Jwt.parse(text)
        except jwt.JwtError as exc:
            self.info_label.setText(f"Not a valid JWT: {exc}")
            self.info_label.setStyleSheet(_ERROR_STYLE)
            return
        self.header_edit.setPlainText(json.dumps(self.token.header, indent=2))
        self.payload_edit.setPlainText(json.dumps(self.token.payload, indent=2))
        lines = [
            f"Algorithm: {self.token.algorithm or '(missing)'}",
            f"Signature: {len(self.token.signature)} bytes",
            *self.token.time_claims(),
        ]
        self.info_label.setText("  ·  ".join(lines))
        self.info_label.setStyleSheet("")

    def _edited_claims(self) -> tuple[dict, dict] | None:
        parts = []
        for name, editor in (("Header", self.header_edit), ("Payload", self.payload_edit)):
            try:
                value = json.loads(editor.toPlainText() or "{}")
            except json.JSONDecodeError as exc:
                self._set_status(f"{name} is not valid JSON: {exc}", error=True)
                return None
            if not isinstance(value, dict):
                self._set_status(f"{name} must be a JSON object", error=True)
                return None
            parts.append(value)
        return parts[0], parts[1]

    def build(self) -> None:
        claims = self._edited_claims()
        if claims is None:
            return
        header, payload = claims
        choice = self.algorithm_combo.currentText()
        try:
            if choice == "none":
                token = jwt.build({**header, "alg": "none"}, payload)
            elif choice in jwt.HMAC_ALGORITHMS:
                token = jwt.sign(
                    {**header, "alg": choice}, payload, self.secret_edit.text().encode()
                )
            else:
                signature = self.token.signature if self.token else b""
                token = jwt.build(header, payload, signature)
        except jwt.JwtError as exc:
            self._set_status(str(exc), error=True)
            return
        self.output_edit.setPlainText(token)
        self._set_status(
            "Token built"
            if choice != self.ALGORITHMS[0]
            else "Token built with the original signature (it will not verify)"
        )

    def verify(self) -> None:
        if self.token is None:
            self._set_status("Paste a valid token first", error=True)
            return
        try:
            ok = jwt.verify_secret(self.token, self.secret_edit.text().encode())
        except jwt.JwtError as exc:
            self._set_status(str(exc), error=True)
            return
        if ok:
            self._set_status("Signature is valid for this secret")
        else:
            self._set_status("Signature does NOT match this secret", error=True)

    def none_variants(self) -> None:
        claims = self._edited_claims()
        if claims is not None:
            self.output_edit.setPlainText("\n".join(jwt.none_variants(*claims)))
            self._set_status("One token per line, each with a different spelling of 'none'")

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(_ERROR_STYLE if error else "")


class DecoderTab(QTabWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setDocumentMode(True)
        self.decoder = DecoderView()
        self.jwt = JwtView()
        self.addTab(self.decoder, "Decoder")
        self.addTab(self.jwt, "JWT")

    def receive(self, data: bytes) -> None:
        """Data sent from another tool. JWTs open in the JWT view."""
        text = data.decode("utf-8", "replace").strip()
        try:
            jwt.Jwt.parse(text)
        except jwt.JwtError:
            self.decoder.set_input(data)
            self.setCurrentWidget(self.decoder)
        else:
            self.jwt.set_token(text)
            self.setCurrentWidget(self.jwt)
