import gzip
import sqlite3
from dataclasses import replace

import pytest

from hastavex.core.storage import ProjectError, ProjectStore
from tests.factories import make_record, make_response


@pytest.fixture
def store(tmp_path):
    project = ProjectStore.create(tmp_path / "test.hvx")
    yield project
    project.close()


def test_upsert_assigns_seq_and_keeps_annotations(store):
    first = store.upsert(make_record("a"))
    second = store.upsert(make_record("b", path="/two"))
    assert (first.seq, second.seq) == (1, 2)
    assert first.status is None

    store.annotate(["a"], highlight="red", comment="interesting")
    updated = store.upsert(make_record("a", response=make_response(b"<p>x</p>")))
    assert updated.seq == 1
    assert (updated.status, updated.length, updated.mime) == (200, 8, "text/html")
    assert (updated.highlight, updated.comment) == ("red", "interesting")
    assert store.upsert(make_record("c")).seq == 3


def test_load_round_trip_with_compressed_body(store):
    body = gzip.compress(b"hello world")
    response = replace(make_response(body), content=b"hello world")
    store.upsert(make_record("a", response=response, tags={"edited"}))

    record = store.load("a")
    assert record.request.headers == [("Host", "example.com")]
    assert record.response.body == body
    assert record.response.content == b"hello world"
    assert record.tags == {"edited"}
    assert store.load("missing") is None


def test_search_delete_clear_and_settings(store):
    store.upsert(make_record("a", response=make_response(b"token=SECRET123")))
    store.upsert(make_record("b", response=make_response(b"nothing here")))
    assert store.search("SECRET123") == {"a"}
    assert store.search("text/html") == {"a", "b"}

    store.delete(["a"])
    assert [s.id for s in store.summaries()] == ["b"]
    store.clear()
    assert store.count() == 0

    store.set_setting("scope", {"include": [1, 2]})
    assert store.get_setting("scope") == {"include": [1, 2]}
    assert store.get_setting("missing", "default") == "default"


def test_reopen_continues_sequence(tmp_path):
    path = tmp_path / "p.hvx"
    store = ProjectStore.create(path)
    store.upsert(make_record("a"))
    store.upsert(make_record("b"))
    store.close()

    reopened = ProjectStore.open(path)
    assert [s.seq for s in reopened.summaries()] == [1, 2]
    assert reopened.upsert(make_record("c")).seq == 3
    reopened.close()


def test_temporary_project_save_as(tmp_path):
    temp = ProjectStore.create_temporary()
    temp_path = temp.path
    temp.upsert(make_record("a"))
    temp.set_setting("k", "v")
    assert temp.temporary and temp.name == "Temporary project"

    saved = temp.save_as(tmp_path / "saved.hvx")
    assert not temp_path.exists()
    assert not saved.temporary and saved.name == "saved"
    assert saved.count() == 1 and saved.get_setting("k") == "v"
    saved.close()


def test_import_records_get_fresh_ids_and_comments(store):
    store.upsert(make_record("a"))
    imported = store.import_records([(make_record("a"), "from burp"), (make_record("x"), "")])
    assert len({s.id for s in store.summaries()}) == 3
    assert imported[0].comment == "from burp" and imported[0].seq == 2


def test_open_rejects_invalid_files(tmp_path):
    with pytest.raises(ProjectError):
        ProjectStore.open(tmp_path / "nope.hvx")

    junk = tmp_path / "junk.hvx"
    junk.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(ProjectError):
        ProjectStore.open(junk)

    other = tmp_path / "other.hvx"
    conn = sqlite3.connect(other)
    conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(ProjectError, match="not a Hastavex project"):
        ProjectStore.open(other)
