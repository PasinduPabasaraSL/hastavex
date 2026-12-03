import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QInputDialog, QMessageBox

from hastavex.core.scope import Scope, ScopeRule
from hastavex.ui.history_model import HIGHLIGHT_COLORS, Column
from hastavex.ui.target_tab import NODE_ROLE
from tests.factories import make_record, make_response


def _visible_paths(view) -> list[str]:
    model = view.filtered
    return [model.index(row, Column.PATH).data() for row in range(model.rowCount())]


@pytest.fixture
def traffic(window):
    session = window.session
    session.record_flow(make_record("a", "/login", make_response(b"token=SECRET")))
    session.record_flow(make_record("b", "/missing", make_response(b"nope", status=404)))
    session.record_flow(make_record("c", "/logo.png", make_response(b"\x89PNG")))
    session.record_flow(make_record("d", "/api/users", make_response(b"[]"), host="api.other.test"))
    session.record_flow(make_record("e", "/pending"))
    return session


def test_history_filters(window, traffic):
    history = window.proxy_tab.history_view
    assert len(_visible_paths(history)) == 5

    history.filter_edit.setText("api")
    history._apply_filter()
    assert _visible_paths(history) == ["/api/users"]

    history.filter_edit.setText(r"^GET .*/(login|missing)$")
    history.regex_check.setChecked(True)
    assert _visible_paths(history) == ["/login", "/missing"]

    history.filter_edit.clear()
    history.regex_check.setChecked(False)
    history.status_actions[4].setChecked(False)
    history.status_actions[0].setChecked(False)
    assert "/missing" not in _visible_paths(history)
    assert "/pending" not in _visible_paths(history)
    assert history.status_button.text() == "Status (2 hidden)"

    history.hide_static_action.setChecked(True)
    assert _visible_paths(history) == ["/login", "/api/users"]

    traffic.set_scope(Scope(include=(ScopeRule(host=r"api\.other\.test"),)))
    history.scope_check.setChecked(True)
    assert _visible_paths(history) == ["/api/users"]


def test_body_search_includes_live_traffic(window, traffic):
    history = window.proxy_tab.history_view
    history.bodies_check.setChecked(True)
    history.filter_edit.setText("SECRET")
    history._apply_filter()
    assert _visible_paths(history) == ["/login"]

    traffic.record_flow(make_record("e", "/pending", make_response(b"more SECRET data")))
    traffic.record_flow(make_record("f", "/other", make_response(b"nothing")))
    assert _visible_paths(history) == ["/login", "/pending"]


def test_filter_is_saved_per_project(window, traffic, tmp_path):
    history = window.proxy_tab.history_view
    history.filter_edit.setText("login")
    history._apply_filter()
    window.save_project_as(tmp_path / "f.hvx")

    window.new_project()
    assert history.filter_edit.text() == ""
    window.open_project(tmp_path / "f.hvx")
    assert history.filter_edit.text() == "login"
    assert _visible_paths(history) == ["/login"]


def test_annotations_scope_and_delete_actions(window, traffic, monkeypatch):
    history = window.proxy_tab.history_view
    history.table.selectRow(0)
    history.table.selectRow(1)
    history.table.selectionModel().select(
        history.filtered.index(0, 0),
        history.table.selectionModel().SelectionFlag.Select
        | history.table.selectionModel().SelectionFlag.Rows,
    )
    selected = history.selected_summaries()
    assert [s.id for s in selected] == ["a", "b"]

    traffic.annotate(["a", "b"], highlight="green")
    background = history.filtered.index(0, Column.PATH).data(Qt.ItemDataRole.BackgroundRole)
    assert background == HIGHLIGHT_COLORS["green"]

    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: ("check auth", True))
    history.edit_comment(history.selected_summaries())
    assert history.filtered.index(1, Column.COMMENT).data() == "check auth"

    history.add_to_scope(history.selected_summaries(), include_path=False)
    assert traffic.scope.contains_url("https://example.com/anything")
    assert not traffic.scope.contains_url("https://api.other.test/")

    history.delete_selected()
    assert _visible_paths(history) == ["/logo.png", "/api/users", "/pending"]
    assert traffic.store.count() == 3


def test_site_map_tree_and_scope_styling(window, traffic):
    site_map = window.target_tab.site_map
    roots = [site_map.tree_model.item(r).text() for r in range(site_map.tree_model.rowCount())]
    assert roots == ["https://api.other.test", "https://example.com"]
    api_host = site_map.tree_model.item(0)
    assert api_host.child(0).text() == "api" and api_host.child(0).child(0).text() == "users"

    assert site_map.flows.filtered.rowCount() == 0
    site_map.tree.setCurrentIndex(site_map.tree_model.item(1).index())
    assert sorted(_visible_paths(site_map.flows)) == ["/login", "/logo.png", "/missing", "/pending"]

    traffic.set_scope(Scope(include=(ScopeRule.for_url("https://example.com/", False),)))
    assert site_map.tree_model.item(1).font().bold()
    assert site_map.tree_model.item(0).foreground().color() == Qt.GlobalColor.gray
    site_map.scope_only_check.setChecked(True)
    assert site_map.tree.isRowHidden(0, site_map.tree.rootIndex())
    assert not site_map.tree.isRowHidden(1, site_map.tree.rootIndex())

    traffic.record_flow(make_record("n", "/new/path", host="zzz.test"))
    zzz = site_map.tree_model.item(2)
    assert zzz.data(NODE_ROLE) == ("https://zzz.test", "")
    assert site_map.tree.isRowHidden(2, site_map.tree.rootIndex())

    site_map._delete_branch("https://example.com", "")
    assert traffic.store.count() == 2


def test_scope_editor_and_skip_out_of_scope(window, traffic):
    scope_view = window.target_tab.scope_view
    include = scope_view.include_table
    include._set_rules((ScopeRule(host=r"example\.com"),))
    assert include.table.rowCount() == 1
    assert include.table.item(0, 2).text() == r"example\.com"

    include.table.item(0, 0).setCheckState(Qt.CheckState.Unchecked)
    assert not traffic.scope.include[0].enabled
    include.table.item(0, 0).setCheckState(Qt.CheckState.Checked)

    scope_view.skip_out_of_scope_check.setChecked(True)
    assert not traffic.log_out_of_scope
    before = traffic.store.count()
    traffic.record_flow(make_record("x", "/ignored", host="elsewhere.test"))
    traffic.record_flow(make_record("y", "/kept"))
    assert traffic.store.count() == before + 1


def test_intercept_in_scope_only_follows_scope(window):
    tab = window.proxy_tab
    tab.options_view.scope_check.setChecked(True)
    assert tab.service.intercept_settings.scope == window.session.scope

    new_scope = Scope(include=(ScopeRule(host=r"target\.test"),))
    window.session.set_scope(new_scope)
    assert tab.service.intercept_settings.scope == new_scope
    tab.options_view.scope_check.setChecked(False)
    assert tab.service.intercept_settings.scope is None


def test_project_save_reopen_and_temporary_cleanup(window, traffic, tmp_path):
    temp_path = traffic.store.path
    traffic.annotate(["a"], comment="keep me")
    traffic.set_scope(Scope(include=(ScopeRule(host=r"example\.com"),)))
    window.proxy_tab.options_view.methods_edit.setText("POST")
    window.proxy_tab.options_view.apply()

    project = tmp_path / "engagement"
    assert window.save_project_as(project)
    assert not temp_path.exists()
    assert window.windowTitle().startswith("engagement - Hastavex")
    assert "saved automatically" in window.project_label.text()

    window.new_project()
    assert window.history_model.rowCount() == 0
    assert window.session.scope == Scope()
    assert window.proxy_tab.options_view.methods_edit.text() == ""

    window.open_project(project.with_suffix(".hvx"))
    assert window.history_model.rowCount() == 5
    assert window.session.scope.include[0].host == r"example\.com"
    assert window.proxy_tab.service.intercept_settings.methods == {"POST"}
    assert window.proxy_tab.options_view.methods_edit.text() == "POST"
    comments = {s.id: s.comment for s in window.history_model.all_summaries()}
    assert comments["a"] == "keep me"

    traffic = window.session
    traffic.record_flow(make_record("z", "/after-reopen"))
    assert window.history_model.all_summaries()[-1].seq == 6


def test_open_invalid_project_shows_error(window, tmp_path, monkeypatch):
    errors = []
    monkeypatch.setattr(QMessageBox, "critical", lambda _p, _t, text: errors.append(text))
    bad = tmp_path / "bad.hvx"
    bad.write_text("garbage" * 100)
    window.open_project(bad)
    assert errors and "not a valid Hastavex project" in errors[0]
    assert window.session.store.temporary


def test_har_export_import_round_trip(window, traffic, tmp_path):
    har = tmp_path / "h.har"
    window.export_har(har)
    window.new_project()
    window.import_traffic("har", har)
    assert window.history_model.rowCount() == 5
    assert "Imported 5 items" in window.statusBar().currentMessage()


def test_close_asks_before_discarding_temporary_data(window, traffic, monkeypatch):
    window.ask_before_discarding = True
    window.show()
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Cancel)
    window.close()
    assert window.isVisible() and not window.session.closed

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Discard)
    window.close()
    assert window.session.closed
