import threading
import time

import pytest

from hastavex.core.intruder import (
    AttackConfig,
    IntruderEngine,
    IntruderError,
    PayloadSet,
    Processor,
    Template,
    auto_mark,
    brute_force,
    case_variations,
    numbers,
    request_count,
)
from hastavex.core.repeater import RepeaterOptions, Target
from tests.servers import echo_server


def _set(*items: str, processors=()) -> PayloadSet:
    return PayloadSet(tuple(items), tuple(processors))


def test_template_parse_build_round_trip():
    text = "GET /?a=\u00a7one\u00a7&b=\u00a7two\u00a7 HTTP/1.1"
    template = Template.parse(text)
    assert template.position_count == 2
    assert template.defaults == ("one", "two")
    assert template.build(["X", "Y"]) == "GET /?a=X&b=Y HTTP/1.1"
    assert template.build([None, "Y"]) == "GET /?a=one&b=Y HTTP/1.1"
    assert template.to_text() == text
    assert Template.parse("no markers").position_count == 0

    with pytest.raises(IntruderError):
        Template.parse("unbalanced \u00a7 marker")
    with pytest.raises(IntruderError):
        template.build(["only-one"])


def test_auto_mark():
    marked = auto_mark("GET /p?id=5&q=hi HTTP/1.1\r\nHost: x\r\n\r\n")
    assert Template.parse(marked).defaults == ("5", "hi")
    body = auto_mark("POST /x HTTP/1.1\r\nHost: x\r\n\r\nuser=bob&pw=secret")
    assert Template.parse(body).defaults == ("bob", "secret")
    assert auto_mark("GET /?a=\u00a71\u00a7 HTTP").count("\u00a7") == 2  # existing markers cleared


def test_payload_generators():
    assert numbers(1, 5) == ["1", "2", "3", "4", "5"]
    assert numbers(10, 0, -5) == ["10", "5", "0"]
    assert numbers(0, 1, 0.5) == ["0.0", "0.5", "1.0"]
    assert numbers(5, 1) == []
    assert brute_force("ab", 1, 2) == ["a", "b", "aa", "ab", "ba", "bb"]
    assert case_variations("aDmin") == ["admin", "ADMIN", "Admin"]
    for bad in (
        lambda: numbers(0, 1, 0),
        lambda: brute_force("", 1, 1),
        lambda: brute_force("abcdefghij", 1, 8),
    ):
        with pytest.raises(IntruderError):
            bad()


def test_processors_and_payload_set():
    processors = [
        Processor("prefix", "<"),
        Processor("suffix", ">"),
        Processor("case", "upper"),
        Processor("transform", "url-encode"),
    ]
    assert _set("a b", processors=processors).items() == ["%3CA%20B%3E"]
    assert _set("x").items() == ["x"]
    regex = _set("2024-01-02", processors=[Processor("regex", r"-", "/")])
    assert regex.items() == ["2024/01/02"]
    lines = PayloadSet.from_lines("a\nb\nc")
    assert lines.items() == ["a", "b", "c"] and len(lines) == 3


def test_request_counts():
    pos2 = 2
    sets2 = [_set("a", "b", "c"), _set("1", "2")]
    assert request_count("sniper", pos2, sets2) == 6  # 2 positions * 3
    assert request_count("battering_ram", pos2, sets2) == 3
    assert request_count("pitchfork", pos2, sets2) == 2  # min(3, 2)
    assert request_count("cluster_bomb", pos2, sets2) == 6  # 3 * 2
    assert request_count("cluster_bomb", 0, sets2) == 0
    assert request_count("pitchfork", pos2, [_set("a")]) == 0  # not enough sets


def _run(config: AttackConfig):
    engine = IntruderEngine()
    results, done = [], threading.Event()
    error = {}

    def finished(err):
        error["value"] = err
        done.set()

    handle = engine.start(config, results.append, finished)
    assert done.wait(20), "attack did not finish"
    engine.close()
    results.sort(key=lambda r: r.index)
    return handle, results, error["value"]


def _config(url, text, attack, sets, **kw):
    return AttackConfig(
        target=Target.parse(url),
        template=Template.parse(text),
        attack_type=attack,
        payload_sets=tuple(sets),
        options=RepeaterOptions(),
        **kw,
    )


def test_sniper_injects_one_position_at_a_time():
    with echo_server() as url:
        config = _config(
            url,
            "GET /?a=\u00a7x\u00a7&b=\u00a7y\u00a7 HTTP/1.1\nHost: h\n\n",
            "sniper",
            [_set("P", "Q")],
            grep_match=("application/json",),
            grep_extract=r'"path": "(/[^"]*)"',
        )
        handle, results, error = _run(config)
    assert error is None and handle.total == 4
    paths = sorted(r.extract for r in results)
    assert paths == ["/?a=P&b=y", "/?a=Q&b=y", "/?a=x&b=P", "/?a=x&b=Q"]
    assert all(r.status == 200 and r.grep["application/json"] for r in results)
    assert results[0].payloads == ["P"]


def test_cluster_bomb_and_pitchfork():
    with echo_server() as url:
        text = "GET /?a=\u00a7\u00a7&b=\u00a7\u00a7 HTTP/1.1\nHost: h\n\n"
        cluster, results, _ = _run(
            _config(
                url,
                text,
                "cluster_bomb",
                [_set("1", "2"), _set("x", "y")],
                grep_extract=r'"path": "(/[^"]*)"',
            )
        )
        assert sorted(r.extract for r in results) == [
            "/?a=1&b=x",
            "/?a=1&b=y",
            "/?a=2&b=x",
            "/?a=2&b=y",
        ]
        _, pitch, _ = _run(
            _config(
                url,
                text,
                "pitchfork",
                [_set("1", "2"), _set("x", "y")],
                grep_extract=r'"path": "(/[^"]*)"',
            )
        )
        assert sorted(r.extract for r in pitch) == ["/?a=1&b=x", "/?a=2&b=y"]


def test_battering_ram_uses_same_payload_everywhere():
    with echo_server() as url:
        _, results, _ = _run(
            _config(
                url,
                "GET /?a=\u00a7\u00a7&b=\u00a7\u00a7 HTTP/1.1\nHost: h\n\n",
                "battering_ram",
                [_set("same", "other")],
                grep_extract=r'"path": "(/[^"]*)"',
            )
        )
    assert sorted(r.extract for r in results) == ["/?a=other&b=other", "/?a=same&b=same"]


def test_validation_errors():
    with echo_server() as url:
        with pytest.raises(IntruderError):
            _run(_config(url, "GET /no-markers HTTP/1.1\n\n", "sniper", [_set("a")]))
        with pytest.raises(IntruderError):
            _run(_config(url, "GET /?a=\u00a7\u00a7 HTTP/1.1\n\n", "sniper", []))
        with pytest.raises(IntruderError):
            _run(
                _config(
                    url,
                    "GET /?a=\u00a7\u00a7&b=\u00a7\u00a7 HTTP/1.1\n\n",
                    "pitchfork",
                    [_set("a")],
                )
            )


def test_pause_resume_and_stop():
    with echo_server() as url:
        config = _config(
            url,
            "GET /?x=\u00a7\u00a7 HTTP/1.1\nHost: h\n\n",
            "sniper",
            [_set(*[str(i) for i in range(60)])],
            concurrency=1,
            delay=0.1,
        )
        engine = IntruderEngine()
        results, done = [], threading.Event()
        handle = engine.start(config, results.append, lambda err: done.set())
        time.sleep(0.35)
        handle.pause()
        assert handle.paused
        time.sleep(0.2)  # let the in-flight request finish and the pause take effect
        paused_count = len(results)
        assert paused_count >= 1
        time.sleep(0.5)
        assert len(results) == paused_count  # nothing new while paused
        handle.resume()
        time.sleep(0.25)
        assert len(results) > paused_count  # progress resumes
        handle.stop()
        assert done.wait(10)
        engine.close()
    assert handle.finished
    assert len(results) < config.total()
