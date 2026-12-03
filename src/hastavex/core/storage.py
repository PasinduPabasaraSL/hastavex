"""SQLite-backed project files (``.hvx``)."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from hastavex.core.models import FlowRecord, FlowSummary, HttpRequestData, HttpResponseData

APP_ID = "hastavex"
SCHEMA_VERSION = 1
PROJECT_SUFFIX = ".hvx"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL UNIQUE,
    client TEXT NOT NULL DEFAULT '',
    ts_start REAL NOT NULL,
    ts_end REAL,
    method TEXT NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    path TEXT NOT NULL,
    req_version TEXT NOT NULL,
    req_headers TEXT NOT NULL,
    req_body BLOB NOT NULL,
    req_content BLOB,
    status INTEGER,
    reason TEXT,
    resp_version TEXT,
    resp_headers TEXT,
    resp_body BLOB,
    resp_content BLOB,
    length INTEGER,
    mime TEXT NOT NULL DEFAULT '',
    error TEXT,
    tags TEXT NOT NULL DEFAULT '[]',
    highlight TEXT,
    comment TEXT NOT NULL DEFAULT ''
);
"""

_SUMMARY_COLUMNS = (
    "id, seq, ts_start, ts_end, method, scheme, host, port, path, status, length, mime, error, "
    "tags, highlight, comment"
)
_PROXY_COLUMNS = (
    "client", "ts_start", "ts_end", "method", "scheme", "host", "port", "path",
    "req_version", "req_headers", "req_body", "req_content",
    "status", "reason", "resp_version", "resp_headers", "resp_body", "resp_content",
    "length", "mime", "error", "tags",
)  # fmt: skip
_UPSERT = (
    f"INSERT INTO flows (id, seq, {', '.join(_PROXY_COLUMNS)}) "
    f"VALUES ({', '.join('?' * (len(_PROXY_COLUMNS) + 2))}) "
    f"ON CONFLICT(id) DO UPDATE SET {', '.join(f'{c} = excluded.{c}' for c in _PROXY_COLUMNS)} "
    f"RETURNING {_SUMMARY_COLUMNS}"
)

_UNSET: Any = object()


class ProjectError(Exception):
    pass


def _summary(row: sqlite3.Row) -> FlowSummary:
    return FlowSummary(
        id=row["id"],
        seq=row["seq"],
        timestamp_start=row["ts_start"],
        timestamp_end=row["ts_end"],
        method=row["method"],
        scheme=row["scheme"],
        host=row["host"],
        port=row["port"],
        path=row["path"],
        status=row["status"],
        length=row["length"],
        mime=row["mime"],
        error=row["error"],
        tags=frozenset(json.loads(row["tags"])),
        highlight=row["highlight"],
        comment=row["comment"],
    )


def _record_values(record: FlowRecord) -> tuple:
    req, resp = record.request, record.response
    return (
        record.client,
        record.timestamp_start,
        record.timestamp_end,
        req.method,
        req.scheme,
        req.host,
        req.port,
        req.path,
        req.http_version,
        json.dumps(req.headers),
        req.body,
        None if req.content == req.body else req.content,
        resp.status_code if resp else None,
        resp.reason if resp else None,
        resp.http_version if resp else None,
        json.dumps(resp.headers) if resp else None,
        resp.body if resp else None,
        None if resp is None or resp.content == resp.body else resp.content,
        len(resp.body) if resp else None,
        resp.mime_type if resp else "",
        record.error,
        json.dumps(sorted(record.tags)),
    )


def _record(row: sqlite3.Row) -> FlowRecord:
    request = HttpRequestData(
        method=row["method"],
        scheme=row["scheme"],
        host=row["host"],
        port=row["port"],
        path=row["path"],
        http_version=row["req_version"],
        headers=[tuple(h) for h in json.loads(row["req_headers"])],
        body=row["req_body"],
        content=row["req_body"] if row["req_content"] is None else row["req_content"],
    )
    response = None
    if row["status"] is not None:
        response = HttpResponseData(
            status_code=row["status"],
            reason=row["reason"] or "",
            http_version=row["resp_version"] or "HTTP/1.1",
            headers=[tuple(h) for h in json.loads(row["resp_headers"] or "[]")],
            body=row["resp_body"] or b"",
            content=row["resp_body"] if row["resp_content"] is None else row["resp_content"],
        )
    return FlowRecord(
        id=row["id"],
        seq=row["seq"],
        client=row["client"],
        timestamp_start=row["ts_start"],
        request=request,
        response=response,
        timestamp_end=row["ts_end"],
        error=row["error"],
        tags=set(json.loads(row["tags"])),
    )


def _remove_db_files(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(f"{path}{suffix}").unlink(missing_ok=True)


class ProjectStore:
    """One open project. Not thread-safe: use it from a single (the GUI) thread."""

    def __init__(self, path: Path, conn: sqlite3.Connection, temporary: bool) -> None:
        self.path = path
        self.temporary = temporary
        self._conn = conn
        self._next_seq = (conn.execute("SELECT MAX(seq) FROM flows").fetchone()[0] or 0) + 1

    @classmethod
    def create_temporary(cls) -> ProjectStore:
        fd, name = tempfile.mkstemp(prefix="hastavex-", suffix=PROJECT_SUFFIX)
        os.close(fd)
        os.unlink(name)
        return cls._connect(Path(name), temporary=True, create=True)

    @classmethod
    def create(cls, path: Path) -> ProjectStore:
        _remove_db_files(path)
        return cls._connect(path, temporary=False, create=True)

    @classmethod
    def open(cls, path: Path) -> ProjectStore:
        if not path.is_file():
            raise ProjectError(f"Project file not found: {path}")
        return cls._connect(path, temporary=False, create=False)

    @classmethod
    def _connect(cls, path: Path, temporary: bool, create: bool) -> ProjectStore:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            if create:
                conn.executescript(_SCHEMA)
                conn.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [("app", APP_ID), ("schema_version", str(SCHEMA_VERSION))],
                )
                conn.commit()
            else:
                cls._check_meta(conn, path)
            return cls(path, conn, temporary)
        except sqlite3.DatabaseError as exc:
            conn.close()
            raise ProjectError(f"{path.name} is not a valid Hastavex project ({exc})") from exc
        except ProjectError:
            conn.close()
            raise

    @staticmethod
    def _check_meta(conn: sqlite3.Connection, path: Path) -> None:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        if meta.get("app") != APP_ID:
            raise ProjectError(f"{path.name} is not a Hastavex project")
        version = int(meta.get("schema_version", 0))
        if version > SCHEMA_VERSION:
            raise ProjectError(
                f"{path.name} was created by a newer Hastavex (schema {version}); please upgrade"
            )

    @property
    def name(self) -> str:
        return "Temporary project" if self.temporary else self.path.stem

    def upsert(self, record: FlowRecord) -> FlowSummary:
        """Insert or update a flow. Sequence numbers are assigned here; annotations are kept."""
        row = self._conn.execute(_UPSERT, (record.id, self._next_seq, *_record_values(record)))
        summary = _summary(row.fetchone())
        if summary.seq == self._next_seq:
            self._next_seq += 1
        return summary

    def import_records(self, items: Iterable[tuple[FlowRecord, str]]) -> list[FlowSummary]:
        """Add (record, comment) pairs under fresh IDs so they never collide with live flows."""
        summaries = []
        for record, comment in items:
            summary = self.upsert(replace(record, id=uuid.uuid4().hex))
            if comment:
                summary = self.annotate([summary.id], comment=comment)[0]
            summaries.append(summary)
        return summaries

    def summaries(self) -> list[FlowSummary]:
        rows = self._conn.execute(f"SELECT {_SUMMARY_COLUMNS} FROM flows ORDER BY seq")
        return [_summary(row) for row in rows]

    def load(self, flow_id: str) -> FlowRecord | None:
        row = self._conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        return _record(row) if row else None

    def records(self) -> Iterator[tuple[FlowRecord, FlowSummary]]:
        for row in self._conn.execute("SELECT * FROM flows ORDER BY seq"):
            yield _record(row), _summary(row)

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    def annotate(
        self, flow_ids: Iterable[str], *, highlight: str | None = _UNSET, comment: str = _UNSET
    ) -> list[FlowSummary]:
        assignments, values = [], []
        if highlight is not _UNSET:
            assignments.append("highlight = ?")
            values.append(highlight)
        if comment is not _UNSET:
            assignments.append("comment = ?")
            values.append(comment)
        ids = list(flow_ids)
        if not assignments or not ids:
            return []
        rows = self._conn.execute(
            f"UPDATE flows SET {', '.join(assignments)} "
            f"WHERE id IN ({', '.join('?' * len(ids))}) RETURNING {_SUMMARY_COLUMNS}",
            (*values, *ids),
        )
        return [_summary(row) for row in rows]

    def delete(self, flow_ids: Iterable[str]) -> None:
        ids = list(flow_ids)
        if ids:
            self._conn.execute(f"DELETE FROM flows WHERE id IN ({', '.join('?' * len(ids))})", ids)

    def clear(self) -> None:
        self._conn.execute("DELETE FROM flows")

    def search(self, needle: str, flow_ids: Iterable[str] | None = None) -> set[str]:
        """IDs of flows whose headers or bodies contain ``needle`` (case-sensitive)."""
        params: dict[str, Any] = {"text": json.dumps(needle)[1:-1], "raw": needle.encode("utf-8")}
        only = ""
        if flow_ids is not None:
            ids = list(flow_ids)
            if not ids:
                return set()
            params |= {f"id{i}": flow_id for i, flow_id in enumerate(ids)}
            only = f" AND id IN ({', '.join(f':id{i}' for i in range(len(ids)))})"
        rows = self._conn.execute(
            "SELECT id FROM flows WHERE (instr(req_headers, :text) > 0"
            " OR instr(resp_headers, :text) > 0"
            " OR instr(COALESCE(req_content, req_body), :raw) > 0"
            f" OR instr(COALESCE(resp_content, resp_body), :raw) > 0){only}",
            params,
        )
        return {row["id"] for row in rows}

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return default if row is None else json.loads(row["value"])

    def set_setting(self, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )

    def commit(self) -> None:
        self._conn.commit()

    def save_as(self, path: Path) -> ProjectStore:
        """Copy this project to ``path``, close this one and return the new store."""
        self.commit()
        if path.resolve() == self.path.resolve():
            return self
        _remove_db_files(path)
        target = sqlite3.connect(path)
        try:
            self._conn.backup(target)
        finally:
            target.close()
        new_store = ProjectStore.open(path)
        self.close()
        return new_store

    def close(self) -> None:
        try:
            self._conn.commit()
        finally:
            self._conn.close()
        if self.temporary:
            _remove_db_files(self.path)
