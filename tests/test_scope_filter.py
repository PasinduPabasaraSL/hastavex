from dataclasses import replace

from hastavex.core.history_filter import NO_RESPONSE, HistoryFilter
from hastavex.core.models import FlowSummary
from hastavex.core.scope import Scope, ScopeRule


def _summary(**overrides) -> FlowSummary:
    base = FlowSummary(
        id="f1",
        seq=1,
        timestamp_start=0.0,
        timestamp_end=0.1,
        method="GET",
        scheme="https",
        host="api.example.com",
        port=443,
        path="/v1/users?id=3",
        status=200,
        length=10,
        mime="application/json",
        error=None,
    )
    return replace(base, **overrides)


def test_empty_scope_contains_everything():
    assert Scope().contains("http", "anything.test", 80, "/")
    assert not Scope().is_defined


def test_scope_include_exclude():
    scope = Scope(
        include=(ScopeRule(host=r"(.*\.)?example\.com"),),
        exclude=(ScopeRule(host=r".*", path=r"^/logout"),),
    )
    assert scope.contains("https", "api.example.com", 443, "/v1")
    assert scope.contains("http", "example.com", 80, "/")
    assert not scope.contains("https", "example.org", 443, "/")
    assert not scope.contains("https", "notexample.com", 443, "/")
    assert not scope.contains("https", "example.com", 443, "/logout?next=/")


def test_scope_rule_scheme_port_and_disabled():
    rule = ScopeRule(host="example\\.com", scheme="https", port=8443)
    assert rule.matches("https", "example.com", 8443, "/")
    assert not rule.matches("http", "example.com", 8443, "/")
    assert not rule.matches("https", "example.com", 443, "/")
    assert not replace(rule, enabled=False).matches("https", "example.com", 8443, "/")
    assert Scope(include=(replace(rule, enabled=False),)).contains("http", "x.test", 80, "/")


def test_scope_rule_for_url_and_serialisation():
    rule = ScopeRule.for_url("https://shop.example.com/admin/users?x=1")
    assert rule.matches("https", "shop.example.com", 443, "/admin/users/5")
    assert rule.matches("https", "shop.example.com", 443, "/admin/users?page=2")
    assert not rule.matches("https", "shop.example.com", 443, "/admin/usersX")
    assert not rule.matches("https", "shop.example.com", 443, "/public")
    assert not rule.matches("https", "shopXexample.com", 443, "/admin/users")
    host_only = ScopeRule.for_url("http://a.test:8080/x", include_path=False)
    assert (host_only.port, host_only.path) == (8080, "")

    scope = Scope(include=(rule,), exclude=(host_only,))
    assert Scope.from_dict(scope.to_dict()) == scope
    assert scope.contains_url("https://shop.example.com/admin/users")
    assert ScopeRule(host="([").validate()
    assert ScopeRule(host="").validate()


def test_history_filter_text_status_and_extensions():
    summary = _summary()
    scope = Scope()
    assert HistoryFilter().accepts(summary, scope)
    assert HistoryFilter(text="USERS").accepts(summary, scope)
    assert not HistoryFilter(text="orders").accepts(summary, scope)
    assert HistoryFilter(text=r"users\?id=\d", regex=True).accepts(summary, scope)
    assert not HistoryFilter(status_classes=frozenset({4, 5})).accepts(summary, scope)
    no_response = _summary(status=None, error="Connection killed.")
    assert HistoryFilter(status_classes=frozenset({NO_RESPONSE})).accepts(no_response, scope)
    assert not HistoryFilter(hide_extensions=frozenset({"png"})).accepts(
        _summary(path="/logo.PNG?v=2"), scope
    )
    assert HistoryFilter(text="([", regex=True).validate()


def test_history_filter_scope_annotations_and_bodies():
    summary = _summary()
    scope = Scope(include=(ScopeRule(host="other\\.test"),))
    assert not HistoryFilter(in_scope_only=True).accepts(summary, scope)
    assert not HistoryFilter(only_annotated=True).accepts(summary, Scope())
    assert HistoryFilter(only_annotated=True).accepts(_summary(comment="look"), Scope())

    body_filter = HistoryFilter(text="secret-token", search_bodies=True)
    assert not body_filter.accepts(summary, Scope(), body_match=False)
    assert body_filter.accepts(summary, Scope(), body_match=True)

    restored = HistoryFilter.from_dict(body_filter.to_dict())
    assert restored == body_filter
