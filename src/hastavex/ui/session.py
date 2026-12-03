from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, QTimer, Signal

from hastavex.core.importexport import IMPORTERS, export_har
from hastavex.core.models import FlowRecord, FlowSummary
from hastavex.core.scope import Scope
from hastavex.core.storage import ProjectStore

COMMIT_INTERVAL_MS = 1000


class Session(QObject):
    """The open project plus its scope. Every view reads and writes traffic through here."""

    summary_updated = Signal(object)
    summaries_removed = Signal(list)
    reset = Signal()
    scope_changed = Signal(object)
    project_changed = Signal()
    project_opened = Signal()
    """A different project was loaded (new/open), as opposed to saved under a new name."""
    persist_requested = Signal()
    """Write any unsaved UI state now: the project is about to be copied, switched or closed."""

    def __init__(self, store: ProjectStore | None = None, parent=None) -> None:
        super().__init__(parent)
        self.store = store or ProjectStore.create_temporary()
        self.closed = False
        self._load_project_settings()
        self._commit_timer = QTimer(self, interval=COMMIT_INTERVAL_MS)
        self._commit_timer.timeout.connect(self.commit)
        self._commit_timer.start()

    def _load_project_settings(self) -> None:
        self.scope = Scope.from_dict(self.store.get_setting("scope", {}))
        self.log_out_of_scope: bool = self.store.get_setting("log_out_of_scope", True)

    @property
    def project_name(self) -> str:
        return self.store.name

    @property
    def has_unsaved_temporary_data(self) -> bool:
        return self.store.temporary and self.store.count() > 0

    # Traffic

    def record_flow(self, record: FlowRecord) -> None:
        if self.closed:
            return
        req = record.request
        if not self.log_out_of_scope and not self.scope.contains(
            req.scheme, req.host, req.port, req.path
        ):
            return
        self.summary_updated.emit(self.store.upsert(record))

    def summaries(self) -> list[FlowSummary]:
        return self.store.summaries()

    def load(self, flow_id: str) -> FlowRecord | None:
        return self.store.load(flow_id)

    def search(self, needle: str, flow_ids: list[str] | None = None) -> set[str]:
        return self.store.search(needle, flow_ids)

    def annotate(self, flow_ids: list[str], **changes: Any) -> None:
        for summary in self.store.annotate(flow_ids, **changes):
            self.summary_updated.emit(summary)

    def delete(self, flow_ids: list[str]) -> None:
        self.store.delete(flow_ids)
        self.summaries_removed.emit(flow_ids)

    def clear_history(self) -> None:
        self.store.clear()
        self.reset.emit()

    # Scope and settings

    def set_scope(self, scope: Scope) -> None:
        self.scope = scope
        self.store.set_setting("scope", scope.to_dict())
        self.scope_changed.emit(scope)

    def set_log_out_of_scope(self, enabled: bool) -> None:
        self.log_out_of_scope = enabled
        self.store.set_setting("log_out_of_scope", enabled)

    def get_setting(self, key: str, default: Any = None) -> Any:
        return self.store.get_setting(key, default)

    def set_setting(self, key: str, value: Any) -> None:
        self.store.set_setting(key, value)

    # Projects

    def new_project(self) -> None:
        self._switch(ProjectStore.create_temporary())

    def open_project(self, path: Path) -> None:
        self._switch(ProjectStore.open(path))

    def save_as(self, path: Path) -> None:
        """Copy the project to ``path`` and keep working in the copy (saved automatically)."""
        self.persist_requested.emit()
        self.store = self.store.save_as(path)
        self.project_changed.emit()

    def _switch(self, store: ProjectStore) -> None:
        self.persist_requested.emit()
        old = self.store
        self.store = store
        old.close()
        self._load_project_settings()
        self.project_changed.emit()
        self.scope_changed.emit(self.scope)
        self.reset.emit()
        self.project_opened.emit()

    def import_file(self, kind: str, path: Path) -> int:
        summaries = self.store.import_records(IMPORTERS[kind](path))
        self.reset.emit()
        return len(summaries)

    def export_har(self, path: Path) -> int:
        self.commit()
        return export_har(self.store.records(), path)

    def commit(self) -> None:
        if not self.closed:
            self.store.commit()

    def close(self) -> None:
        if self.closed:
            return
        self.persist_requested.emit()
        self.closed = True
        self._commit_timer.stop()
        self.store.close()
