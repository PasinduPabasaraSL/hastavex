from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from hastavex.core import codec
from hastavex.core.intruder import (
    ATTACK_TYPES,
    MARKER,
    AttackConfig,
    AttackResult,
    IntruderEngine,
    IntruderError,
    PayloadSet,
    Processor,
    Template,
    auto_mark,
    brute_force,
    case_variations,
    numbers,
)
from hastavex.core.models import FlowRecord
from hastavex.core.repeater import RepeaterOptions, Target, request_from_record
from hastavex.ui.session import Session
from hastavex.ui.widgets.message_view import MessageView

SETTING = "intruder"
_ERROR_STYLE = "color: #d9534f;"
_SAVE_DELAY_MS = 1000
_ATTACK_LABELS = {
    "sniper": "Sniper (one position at a time)",
    "battering_ram": "Battering ram (same payload everywhere)",
    "pitchfork": "Pitchfork (one list per position, in parallel)",
    "cluster_bomb": "Cluster bomb (every combination)",
}
_PREVIEW_LIMIT = 200


def _mono() -> QPlainTextEdit:
    editor = QPlainTextEdit()
    editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    return editor


class PositionsView(QWidget):
    """Target, attack type and the request with ``§`` payload markers."""

    changed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.target_edit = QLineEdit(placeholderText="https://example.com")
        self.attack_combo = QComboBox()
        for attack in ATTACK_TYPES:
            self.attack_combo.addItem(_ATTACK_LABELS[attack], attack)
        self.add_button = QPushButton(f"Add {MARKER} (wrap selection)")
        self.auto_button = QPushButton("Auto-mark parameters")
        self.clear_button = QPushButton(f"Clear {MARKER}")
        self.editor = MessageView(f"Request - wrap each payload spot in {MARKER} markers", True)
        self.count_label = QLabel()

        top = QFormLayout()
        top.addRow("Target:", self.target_edit)
        top.addRow("Attack type:", self.attack_combo)
        buttons = QHBoxLayout()
        for button in (self.add_button, self.auto_button, self.clear_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        buttons.addWidget(self.count_label)

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addLayout(buttons)
        layout.addWidget(self.editor)

        self.add_button.clicked.connect(self._wrap_selection)
        self.auto_button.clicked.connect(self._auto_mark)
        self.clear_button.clicked.connect(self._clear_markers)
        self.attack_combo.currentIndexChanged.connect(self.changed)
        self.editor.editor.textChanged.connect(self.changed)
        self.target_edit.textChanged.connect(self.changed)

    @property
    def attack_type(self):
        return self.attack_combo.currentData()

    def template(self) -> Template:
        return Template.parse(self.editor.text())

    def position_count(self) -> int:
        try:
            return self.template().position_count
        except IntruderError:
            return -1

    def set_request(self, target: str, text: str) -> None:
        self.target_edit.setText(target)
        self.editor.set_text(text)

    def update_count(self) -> None:
        count = self.position_count()
        if count < 0:
            self.count_label.setText(f"Unbalanced {MARKER} markers")
            self.count_label.setStyleSheet(_ERROR_STYLE)
        else:
            self.count_label.setText(f"{count} payload position(s)")
            self.count_label.setStyleSheet("")

    def _wrap_selection(self) -> None:
        cursor = self.editor.editor.textCursor()
        cursor.insertText(f"{MARKER}{cursor.selectedText()}{MARKER}")

    def _auto_mark(self) -> None:
        self.editor.set_text(auto_mark(self.editor.text()))

    def _clear_markers(self) -> None:
        self.editor.set_text(self.editor.text().replace(MARKER, ""))


class PayloadSetEditor(QWidget):
    """Builds one PayloadSet: a source plus optional per-item processing."""

    changed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.type_combo = QComboBox()
        self.type_combo.addItems(["Simple list", "Numbers", "Brute force", "Case variations"])

        self.list_edit = _mono()
        self.list_edit.setPlaceholderText("One payload per line")
        self.num_from = QDoubleSpinBox(minimum=-1e9, maximum=1e9, value=0)
        self.num_to = QDoubleSpinBox(minimum=-1e9, maximum=1e9, value=100)
        self.num_step = QDoubleSpinBox(minimum=-1e6, maximum=1e6, value=1, decimals=3)
        self.charset_edit = QLineEdit("abc")
        self.brute_min = QSpinBox(minimum=1, maximum=8, value=1)
        self.brute_max = QSpinBox(minimum=1, maximum=8, value=2)
        self.case_edit = _mono()
        self.case_edit.setPlaceholderText("One word per line (admin -> admin, ADMIN, Admin...)")

        numbers_page = QWidget()
        numbers_form = QFormLayout(numbers_page)
        numbers_form.addRow("From:", self.num_from)
        numbers_form.addRow("To:", self.num_to)
        numbers_form.addRow("Step:", self.num_step)
        brute_page = QWidget()
        brute_form = QFormLayout(brute_page)
        brute_form.addRow("Character set:", self.charset_edit)
        brute_form.addRow("Min length:", self.brute_min)
        brute_form.addRow("Max length:", self.brute_max)

        self.stack = QStackedWidget()
        for widget in (self.list_edit, numbers_page, brute_page, self.case_edit):
            self.stack.addWidget(widget)

        self.prefix_edit = QLineEdit()
        self.suffix_edit = QLineEdit()
        self.transform_combo = QComboBox()
        self.transform_combo.addItem("No encoding", None)
        for transform in codec.transforms_of("encode") + codec.transforms_of("hash"):
            self.transform_combo.addItem(transform.title, transform.id)
        self.case_combo = QComboBox()
        self.case_combo.addItems(["Keep case", "UPPERCASE", "lowercase"])
        processing = QFormLayout()
        processing.addRow("Prefix:", self.prefix_edit)
        processing.addRow("Suffix:", self.suffix_edit)
        processing.addRow("Encode/hash:", self.transform_combo)
        processing.addRow("Change case:", self.case_combo)

        self.preview_label = QLabel()
        self.preview_label.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.addWidget(self.type_combo)
        layout.addWidget(self.stack, 1)
        layout.addWidget(QLabel("<b>Payload processing</b>"))
        layout.addLayout(processing)
        layout.addWidget(self.preview_label)

        self.type_combo.currentIndexChanged.connect(self.stack.setCurrentIndex)
        widgets = (
            self.type_combo,
            self.list_edit,
            self.case_edit,
            self.charset_edit,
            self.prefix_edit,
            self.suffix_edit,
        )
        for widget in widgets:
            signal = widget.textChanged if hasattr(widget, "textChanged") else None
            (signal or widget.currentIndexChanged).connect(self.changed)
        for spin in (self.num_from, self.num_to, self.num_step, self.brute_min, self.brute_max):
            spin.valueChanged.connect(self.changed)
        for combo in (self.transform_combo, self.case_combo):
            combo.currentIndexChanged.connect(self.changed)

    def _base(self) -> list[str]:
        kind = self.type_combo.currentIndex()
        if kind == 0:
            return self.list_edit.toPlainText().splitlines()
        if kind == 1:
            return numbers(self.num_from.value(), self.num_to.value(), self.num_step.value())
        if kind == 2:
            return brute_force(
                self.charset_edit.text(), self.brute_min.value(), self.brute_max.value()
            )
        base: list[str] = []
        for word in self.case_edit.toPlainText().splitlines():
            base.extend(case_variations(word))
        return base

    def _processors(self) -> list[Processor]:
        processors = []
        if self.prefix_edit.text():
            processors.append(Processor("prefix", self.prefix_edit.text()))
        if self.suffix_edit.text():
            processors.append(Processor("suffix", self.suffix_edit.text()))
        if self.case_combo.currentIndex():
            processors.append(
                Processor("case", "upper" if self.case_combo.currentIndex() == 1 else "lower")
            )
        if self.transform_combo.currentData():
            processors.append(Processor("transform", self.transform_combo.currentData()))
        return processors

    def payload_set(self) -> PayloadSet:
        return PayloadSet(tuple(self._base()), tuple(self._processors()))

    def update_preview(self) -> None:
        try:
            items = self.payload_set().items()
        except IntruderError as exc:
            self.preview_label.setText(str(exc))
            self.preview_label.setStyleSheet(_ERROR_STYLE)
            return
        sample = ", ".join(items[:8])
        more = ", ..." if len(items) > 8 else ""
        self.preview_label.setText(
            f"{len(items):,} payloads: {sample}{more}" if items else "No payloads yet"
        )
        self.preview_label.setStyleSheet("")

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type_combo.currentIndex(),
            "list": self.list_edit.toPlainText(),
            "case": self.case_edit.toPlainText(),
            "numbers": [self.num_from.value(), self.num_to.value(), self.num_step.value()],
            "charset": self.charset_edit.text(),
            "brute": [self.brute_min.value(), self.brute_max.value()],
            "prefix": self.prefix_edit.text(),
            "suffix": self.suffix_edit.text(),
            "transform": self.transform_combo.currentData(),
            "case_change": self.case_combo.currentIndex(),
        }

    def load_dict(self, data: dict[str, Any]) -> None:
        self.type_combo.setCurrentIndex(data.get("type", 0))
        self.list_edit.setPlainText(data.get("list", ""))
        self.case_edit.setPlainText(data.get("case", ""))
        nums = data.get("numbers", [0, 100, 1])
        self.num_from.setValue(nums[0])
        self.num_to.setValue(nums[1])
        self.num_step.setValue(nums[2])
        self.charset_edit.setText(data.get("charset", "abc"))
        brute = data.get("brute", [1, 2])
        self.brute_min.setValue(brute[0])
        self.brute_max.setValue(brute[1])
        self.prefix_edit.setText(data.get("prefix", ""))
        self.suffix_edit.setText(data.get("suffix", ""))
        index = self.transform_combo.findData(data.get("transform"))
        self.transform_combo.setCurrentIndex(max(0, index))
        self.case_combo.setCurrentIndex(data.get("case_change", 0))


class PayloadsView(QWidget):
    """One PayloadSetEditor per payload set, chosen from a dropdown."""

    changed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.selector = QComboBox()
        self.stack = QStackedWidget()
        self.editors: list[PayloadSetEditor] = []
        self.info_label = QLabel()

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Payload set:"))
        bar.addWidget(self.selector)
        bar.addWidget(self.info_label, 1)
        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self.stack, 1)

        self.selector.currentIndexChanged.connect(self.stack.setCurrentIndex)
        self._set_count(1)

    def _add_editor(self) -> PayloadSetEditor:
        editor = PayloadSetEditor()
        editor.changed.connect(self.changed)
        self.editors.append(editor)
        self.stack.addWidget(editor)
        return editor

    def _set_count(self, count: int) -> None:
        count = max(count, 1)
        while len(self.editors) < count:
            self._add_editor()
        current = self.selector.currentIndex()
        self.selector.blockSignals(True)
        self.selector.clear()
        for i in range(count):
            self.selector.addItem(f"Set {i + 1}")
        self.selector.setCurrentIndex(min(max(current, 0), count - 1))
        self.selector.blockSignals(False)
        self.stack.setCurrentIndex(self.selector.currentIndex())

    def configure(self, attack_type: str, positions: int) -> None:
        needed = 1 if attack_type in ("sniper", "battering_ram") else max(positions, 1)
        self._set_count(needed)
        if attack_type in ("sniper", "battering_ram"):
            self.info_label.setText("This attack uses a single payload set.")
        else:
            self.info_label.setText(f"One payload set per position ({positions}).")

    def active_count(self) -> int:
        return self.selector.count()

    def payload_sets(self) -> list[PayloadSet]:
        return [self.editors[i].payload_set() for i in range(self.active_count())]

    def update_previews(self) -> None:
        for i in range(self.active_count()):
            self.editors[i].update_preview()

    def to_dict(self) -> list[dict[str, Any]]:
        return [editor.to_dict() for editor in self.editors]

    def load_dict(self, data: list[dict[str, Any]]) -> None:
        while len(self.editors) < len(data):
            self._add_editor()
        for editor, item in zip(self.editors, data, strict=False):
            editor.load_dict(item)


class OptionsView(QWidget):
    changed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.concurrency = QSpinBox(minimum=1, maximum=100, value=10)
        self.delay = QDoubleSpinBox(minimum=0, maximum=60, value=0, decimals=2, suffix=" s")
        self.timeout = QDoubleSpinBox(minimum=1, maximum=600, value=30, decimals=0, suffix=" s")
        self.follow_redirects = QComboBox()
        self.follow_redirects.addItems(["Don't follow redirects", "Follow redirects"])
        self.http2 = QComboBox()
        self.http2.addItems(["HTTP/1.1", "HTTP/2 (if offered)"])
        self.grep_match = _mono()
        self.grep_match.setPlaceholderText("Flag responses containing these strings (one per line)")
        self.grep_match.setMaximumHeight(90)
        self.grep_extract = QLineEdit(placeholderText="Extract: regex (first group captured)")

        form = QFormLayout()
        form.addRow("Concurrent requests:", self.concurrency)
        form.addRow("Delay between requests:", self.delay)
        form.addRow("Timeout:", self.timeout)
        form.addRow("Redirects:", self.follow_redirects)
        form.addRow("Protocol:", self.http2)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(QLabel("<b>Grep - match</b>"))
        layout.addWidget(self.grep_match)
        layout.addWidget(QLabel("<b>Grep - extract</b>"))
        layout.addWidget(self.grep_extract)
        layout.addStretch(1)

        for spin in (self.concurrency, self.delay, self.timeout):
            spin.valueChanged.connect(self.changed)
        for combo in (self.follow_redirects, self.http2):
            combo.currentIndexChanged.connect(self.changed)
        self.grep_match.textChanged.connect(self.changed)
        self.grep_extract.textChanged.connect(self.changed)

    def options(self) -> RepeaterOptions:
        return RepeaterOptions(
            follow_redirects=bool(self.follow_redirects.currentIndex()),
            http2=bool(self.http2.currentIndex()),
            timeout=self.timeout.value(),
        )

    def grep_matches(self) -> tuple[str, ...]:
        return tuple(line for line in self.grep_match.toPlainText().splitlines() if line)

    def to_dict(self) -> dict[str, Any]:
        return {
            "concurrency": self.concurrency.value(),
            "delay": self.delay.value(),
            "timeout": self.timeout.value(),
            "follow": self.follow_redirects.currentIndex(),
            "http2": self.http2.currentIndex(),
            "grep_match": self.grep_match.toPlainText(),
            "grep_extract": self.grep_extract.text(),
        }

    def load_dict(self, data: dict[str, Any]) -> None:
        self.concurrency.setValue(data.get("concurrency", 10))
        self.delay.setValue(data.get("delay", 0))
        self.timeout.setValue(data.get("timeout", 30))
        self.follow_redirects.setCurrentIndex(data.get("follow", 0))
        self.http2.setCurrentIndex(data.get("http2", 0))
        self.grep_match.setPlainText(data.get("grep_match", ""))
        self.grep_extract.setText(data.get("grep_extract", ""))


class _Bridge(QObject):
    result = Signal(object)
    finished = Signal(object)


_BASE_COLUMNS = ["#", "Payload", "Status", "Length", "Time (ms)"]


class IntruderTab(QWidget):
    """Configure and run a fuzzing attack, with live results."""

    def __init__(self, session: Session, engine: IntruderEngine | None = None, parent=None) -> None:
        super().__init__(parent)
        self.session = session
        self.engine = engine or IntruderEngine()
        self._bridge = _Bridge(self)
        self._handle = None
        self._results: list[AttackResult] = []
        self._grep_names: list[str] = []
        self._loading = False

        self.positions = PositionsView()
        self.payloads = PayloadsView()
        self.options = OptionsView()
        config_tabs = QTabWidget()
        config_tabs.addTab(self.positions, "Positions")
        config_tabs.addTab(self.payloads, "Payloads")
        config_tabs.addTab(self.options, "Options")

        self.start_button = QPushButton("Start attack")
        self.pause_button = QPushButton("Pause")
        self.stop_button = QPushButton("Stop")
        self.progress = QProgressBar()
        self.status_label = QLabel()
        controls = QHBoxLayout()
        for button in (self.start_button, self.pause_button, self.stop_button):
            controls.addWidget(button)
        controls.addWidget(self.progress, 1)
        controls.addWidget(self.status_label)

        self.table = QTableWidget(0, len(_BASE_COLUMNS))
        self.table.setHorizontalHeaderLabels(_BASE_COLUMNS)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.request_view = MessageView("Request")
        self.response_view = MessageView("Response")
        preview = QSplitter(Qt.Orientation.Horizontal)
        preview.addWidget(self.request_view)
        preview.addWidget(self.response_view)
        results_split = QSplitter(Qt.Orientation.Vertical)
        results_split.addWidget(self.table)
        results_split.addWidget(preview)

        main = QSplitter(Qt.Orientation.Vertical)
        main.addWidget(config_tabs)
        bottom = QWidget()
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.addLayout(controls)
        bottom_layout.addWidget(results_split, 1)
        main.addWidget(bottom)
        layout = QVBoxLayout(self)
        layout.addWidget(main)

        self._save_timer = QTimer(self, singleShot=True, interval=_SAVE_DELAY_MS)
        self._save_timer.timeout.connect(self.save)
        self.start_button.clicked.connect(self.start_attack)
        self.pause_button.clicked.connect(self.toggle_pause)
        self.stop_button.clicked.connect(self.stop_attack)
        self.table.itemSelectionChanged.connect(self._show_selected)
        self.positions.changed.connect(self._on_config_changed)
        self.payloads.changed.connect(self._on_payloads_changed)
        self.options.changed.connect(self._schedule_save)
        self._bridge.result.connect(self._add_result)
        self._bridge.finished.connect(self._on_finished)
        session.persist_requested.connect(self.save)
        session.project_opened.connect(self.load)

        self.load()

    # ------------------------------------------------------------------ config

    def _on_config_changed(self) -> None:
        self.positions.update_count()
        self.payloads.configure(self.positions.attack_type, max(self.positions.position_count(), 0))
        self._schedule_save()

    def _on_payloads_changed(self) -> None:
        self.payloads.update_previews()
        self._schedule_save()

    def build_config(self) -> AttackConfig:
        return AttackConfig(
            target=Target.parse(self.positions.target_edit.text()),
            template=self.positions.template(),
            attack_type=self.positions.attack_type,
            payload_sets=tuple(self.payloads.payload_sets()),
            options=self.options.options(),
            concurrency=self.options.concurrency.value(),
            delay=self.options.delay.value(),
            grep_match=self.options.grep_matches(),
            grep_extract=self.options.grep_extract.text(),
        )

    def load_record(self, record: FlowRecord) -> None:
        target, text, http2 = request_from_record(record)
        self.positions.set_request(str(target), auto_mark(text))
        self.options.http2.setCurrentIndex(1 if http2 else 0)
        self._on_config_changed()

    # ------------------------------------------------------------------ running

    def start_attack(self) -> None:
        if self._handle is not None and not self._handle.finished:
            return
        try:
            config = self.build_config()
            config.validate()
        except IntruderError as exc:
            self._set_status(str(exc), error=True)
            return
        self._results.clear()
        self._grep_names = list(config.grep_match)
        self._reset_table(config)
        self.progress.setMaximum(config.total())
        self.progress.setValue(0)
        self._set_status(f"Running: 0/{config.total():,}")
        self._handle = self.engine.start(
            config,
            lambda result: self._bridge.result.emit(result),
            lambda error: self._bridge.finished.emit(error),
        )
        self._update_buttons()

    def toggle_pause(self) -> None:
        if self._handle is None or self._handle.finished:
            return
        if self._handle.paused:
            self._handle.resume()
        else:
            self._handle.pause()
        self._update_buttons()

    def stop_attack(self) -> None:
        if self._handle is not None:
            self._handle.stop()

    def _reset_table(self, config: AttackConfig) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        columns = _BASE_COLUMNS + self._grep_names
        if config.grep_extract:
            columns.append("Extract")
        columns.append("Error")
        self.table.setColumnCount(len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self._has_extract = bool(config.grep_extract)
        self.table.setSortingEnabled(True)

    def _add_result(self, result: AttackResult) -> None:
        self._results.append(result)
        self.table.setSortingEnabled(False)
        row = self.table.rowCount()
        self.table.insertRow(row)
        values = [
            str(result.index),
            " / ".join(result.payloads),
            str(result.status) if result.status else "-",
            str(result.length),
            str(result.elapsed_ms),
        ]
        for column, text in enumerate(values):
            item = QTableWidgetItem()
            item.setData(
                Qt.ItemDataRole.DisplayRole,
                int(text) if column in (0, 3, 4) and text.lstrip("-").isdigit() else text,
            )
            if column == 0:
                item.setData(Qt.ItemDataRole.UserRole, len(self._results) - 1)
            self.table.setItem(row, column, item)
        column = len(_BASE_COLUMNS)
        for name in self._grep_names:
            hit = result.grep.get(name, False)
            cell = QTableWidgetItem("yes" if hit else "")
            if hit:
                cell.setBackground(QColor("#a9dfa3"))
            self.table.setItem(row, column, cell)
            column += 1
        if self._has_extract:
            self.table.setItem(row, column, QTableWidgetItem(result.extract))
            column += 1
        self.table.setItem(row, column, QTableWidgetItem(result.error or ""))
        self.table.setSortingEnabled(True)
        self.progress.setValue(self.progress.value() + 1)
        total = self.progress.maximum()
        self._set_status(f"Running: {len(self._results):,}/{total:,}")
        if self.table.currentRow() < 0:
            self.table.selectRow(0)

    def _on_finished(self, error: str | None) -> None:
        total = self.progress.maximum()
        done = len(self._results)
        if error == "stopped":
            self._set_status(f"Stopped at {done:,}/{total:,}")
        elif error:
            self._set_status(error, error=True)
        else:
            self._set_status(f"Finished: {done:,} requests")
        self._update_buttons()

    def _show_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if item is None:
            return
        result = self._results[item.data(Qt.ItemDataRole.UserRole)]
        self.request_view.set_text(result.request)
        if result.response is not None:
            self.response_view.set_message(result.response.raw_head(), result.response.content)
        else:
            self.response_view.set_text(f"[Error] {result.error}")

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(_ERROR_STYLE if error else "")

    def _update_buttons(self) -> None:
        running = self._handle is not None and not self._handle.finished
        self.start_button.setEnabled(not running)
        self.pause_button.setEnabled(running)
        self.stop_button.setEnabled(running)
        if running and self._handle.paused:
            self.pause_button.setText("Resume")
        else:
            self.pause_button.setText("Pause")

    # ------------------------------------------------------------------ persistence

    def _schedule_save(self) -> None:
        if not self._loading:
            self._save_timer.start()

    def save(self) -> None:
        self._save_timer.stop()
        if self._loading or self.session.closed:
            return
        self.session.set_setting(
            SETTING,
            {
                "target": self.positions.target_edit.text(),
                "request": self.positions.editor.text(),
                "attack": self.positions.attack_type,
                "payloads": self.payloads.to_dict(),
                "options": self.options.to_dict(),
            },
        )

    def load(self) -> None:
        self._loading = True
        try:
            data = self.session.get_setting(SETTING, {}) or {}
            index = self.positions.attack_combo.findData(data.get("attack", "sniper"))
            self.positions.attack_combo.setCurrentIndex(max(0, index))
            self.positions.set_request(data.get("target", ""), data.get("request", ""))
            if data.get("payloads"):
                self.payloads.load_dict(data["payloads"])
            self.options.load_dict(data.get("options", {}))
        finally:
            self._loading = False
        self._on_config_changed()
        self.payloads.update_previews()
        self._update_buttons()

    def shutdown(self) -> None:
        self.save()
        if self._handle is not None:
            self._handle.stop()
        self.engine.close()
