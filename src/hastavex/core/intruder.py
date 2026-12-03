"""Intruder: send many requests with payloads injected at marked positions."""

from __future__ import annotations

import asyncio
import itertools
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Literal

from hastavex.core import codec
from hastavex.core.models import HttpResponseData
from hastavex.core.repeater import RepeaterOptions, RepeaterResult, Target, send_request

MARKER = "\u00a7"  # §
AttackType = Literal["sniper", "battering_ram", "pitchfork", "cluster_bomb"]
ATTACK_TYPES: tuple[AttackType, ...] = ("sniper", "battering_ram", "pitchfork", "cluster_bomb")
MAX_GENERATED = 1_000_000
"""Safety cap on how many payloads a single generator (e.g. brute force) will produce."""


class IntruderError(ValueError):
    pass


# ---------------------------------------------------------------------- template


@dataclass(frozen=True, slots=True)
class Template:
    """A request split at ``§...§`` markers into literal parts and position defaults."""

    parts: tuple[str, ...]
    defaults: tuple[str, ...]

    @property
    def position_count(self) -> int:
        return len(self.defaults)

    @classmethod
    def parse(cls, text: str, marker: str = MARKER) -> Template:
        chunks = text.split(marker)
        if len(chunks) % 2 == 0:
            raise IntruderError(f"Unbalanced {marker} markers: found {len(chunks) - 1}")
        return cls(tuple(chunks[0::2]), tuple(chunks[1::2]))

    def build(self, values: Sequence[str]) -> str:
        """Fill each position; a value of ``None`` keeps that position's default."""
        if len(values) != self.position_count:
            raise IntruderError("Wrong number of payloads for this template")
        out = [self.parts[0]]
        for i, value in enumerate(values):
            out.append(self.defaults[i] if value is None else value)
            out.append(self.parts[i + 1])
        return "".join(out)

    def to_text(self, marker: str = MARKER) -> str:
        out = [self.parts[0]]
        for i, default in enumerate(self.defaults):
            out.append(f"{marker}{default}{marker}")
            out.append(self.parts[i + 1])
        return "".join(out)


_AUTO_PARAM = re.compile(r"([?&][^=&\s]+=)([^&\s#]*)")


def auto_mark(text: str, marker: str = MARKER) -> str:
    """Wrap the value of every query/body ``name=value`` parameter in markers."""
    text = text.replace(marker, "")
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        head, sep, body = text.partition("\n\n")

    def wrap(match: re.Match[str]) -> str:
        return f"{match.group(1)}{marker}{match.group(2)}{marker}"

    marked_head = _AUTO_PARAM.sub(wrap, head)
    marked_body = ""
    if body:
        marked_body = re.sub(
            r"(^|&)([^=&\s]+=)([^&\s]*)",
            lambda m: f"{m.group(1)}{m.group(2)}{marker}{m.group(3)}{marker}",
            body,
        )
    return marked_head + sep + marked_body


# ---------------------------------------------------------------------- payloads


@dataclass(frozen=True, slots=True)
class Processor:
    """A per-payload transform applied in order before the payload is injected."""

    kind: Literal["prefix", "suffix", "transform", "case", "regex"]
    a: str = ""
    b: str = ""

    def apply(self, value: str) -> str:
        if self.kind == "prefix":
            return self.a + value
        if self.kind == "suffix":
            return value + self.a
        if self.kind == "case":
            return value.upper() if self.a == "upper" else value.lower()
        if self.kind == "regex":
            return re.sub(self.a, self.b, value)
        if self.kind == "transform":
            return codec.apply(self.a, value.encode("utf-8", "surrogateescape")).decode(
                "utf-8", "surrogateescape"
            )
        raise IntruderError(f"Unknown processor: {self.kind}")


def numbers(start: float, stop: float, step: float = 1) -> list[str]:
    if step == 0:
        raise IntruderError("Step cannot be zero")
    whole = float(start).is_integer() and float(stop).is_integer() and float(step).is_integer()
    values: list[str] = []
    count = int((stop - start) / step) + 1 if (stop - start) * step >= 0 else 0
    if count > MAX_GENERATED:
        raise IntruderError(f"Number range would produce {count:,} payloads")
    for i in range(max(count, 0)):
        value = start + i * step
        values.append(str(int(value)) if whole else repr(round(value, 10)))
    return values


def brute_force(charset: str, min_length: int, max_length: int) -> list[str]:
    if not charset or min_length < 1 or max_length < min_length:
        raise IntruderError("Invalid brute-force settings")
    total = sum(len(charset) ** n for n in range(min_length, max_length + 1))
    if total > MAX_GENERATED:
        raise IntruderError(f"Brute force would produce {total:,} payloads")
    out = []
    for length in range(min_length, max_length + 1):
        out.extend("".join(combo) for combo in itertools.product(charset, repeat=length))
    return out


def case_variations(word: str) -> list[str]:
    seen: list[str] = []
    for variant in (word.lower(), word.upper(), word.capitalize(), word.title()):
        if variant not in seen:
            seen.append(variant)
    return seen


@dataclass(frozen=True, slots=True)
class PayloadSet:
    """A base list of payloads plus optional per-item processing."""

    base: tuple[str, ...]
    processors: tuple[Processor, ...] = ()

    @classmethod
    def from_lines(cls, text: str, processors: Iterable[Processor] = ()) -> PayloadSet:
        return cls(tuple(text.splitlines()), tuple(processors))

    def items(self) -> list[str]:
        out = []
        for value in self.base:
            for processor in self.processors:
                value = processor.apply(value)
            out.append(value)
        return out

    def __len__(self) -> int:
        return len(self.base)


# ---------------------------------------------------------------------- attack planning


def request_count(attack: AttackType, positions: int, sets: Sequence[PayloadSet]) -> int:
    if positions == 0 or not sets:
        return 0
    if attack == "sniper":
        return positions * len(sets[0])
    if attack == "battering_ram":
        return len(sets[0])
    lengths = [len(s) for s in sets[:positions]]
    if len(lengths) < positions:
        return 0
    if attack == "pitchfork":
        return min(lengths)
    product = 1
    for length in lengths:
        product *= length
    return product


def _combinations(
    attack: AttackType, positions: int, sets: Sequence[PayloadSet]
) -> Iterator[list[str | None]]:
    """Yield the payload values for each request (``None`` means keep the default)."""
    if attack == "sniper":
        items = sets[0].items()
        for position in range(positions):
            for payload in items:
                row: list[str | None] = [None] * positions
                row[position] = payload
                yield row
    elif attack == "battering_ram":
        for payload in sets[0].items():
            yield [payload] * positions
    else:
        materialised = [s.items() for s in sets[:positions]]
        if attack == "pitchfork":
            yield from (list(row) for row in zip(*materialised, strict=False))
        else:
            yield from (list(row) for row in itertools.product(*materialised))


@dataclass(frozen=True, slots=True)
class AttackConfig:
    target: Target
    template: Template
    attack_type: AttackType
    payload_sets: tuple[PayloadSet, ...]
    options: RepeaterOptions = field(default_factory=RepeaterOptions)
    concurrency: int = 10
    delay: float = 0.0
    """Seconds a worker waits after finishing a request before taking the next one."""
    grep_match: tuple[str, ...] = ()
    grep_extract: str = ""

    def validate(self) -> None:
        positions = self.template.position_count
        if positions == 0:
            raise IntruderError("Mark at least one payload position with " + MARKER)
        if not self.payload_sets:
            raise IntruderError("Add at least one payload")
        needed = 1 if self.attack_type in ("sniper", "battering_ram") else positions
        if len(self.payload_sets) < needed:
            raise IntruderError(
                f"{self.attack_type.replace('_', ' ').title()} needs {needed} payload set(s) "
                f"for {positions} position(s)"
            )
        if self.grep_extract:
            codec_safe_compile(self.grep_extract)
        if self.concurrency < 1:
            raise IntruderError("Concurrency must be at least 1")

    def total(self) -> int:
        return request_count(self.attack_type, self.template.position_count, self.payload_sets)

    def combinations(self) -> Iterator[list[str | None]]:
        return _combinations(self.attack_type, self.template.position_count, self.payload_sets)


def codec_safe_compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise IntruderError(f"Invalid grep regex: {exc}") from None


# ---------------------------------------------------------------------- results


@dataclass(slots=True)
class AttackResult:
    index: int
    payloads: list[str]
    result: RepeaterResult
    grep: dict[str, bool] = field(default_factory=dict)
    extract: str = ""
    request: str = ""

    @property
    def response(self) -> HttpResponseData | None:
        return self.result.response

    @property
    def status(self) -> int | None:
        return self.result.response.status_code if self.result.response else None

    @property
    def length(self) -> int:
        return len(self.result.response.body) if self.result.response else 0

    @property
    def elapsed_ms(self) -> int:
        return self.result.elapsed_ms

    @property
    def error(self) -> str | None:
        return self.result.error


def analyse(result: RepeaterResult, matches: Sequence[str], extract: str) -> tuple[dict, str]:
    body = b""
    if result.response is not None:
        body = result.response.raw_head() + result.response.content
    text = body.decode("utf-8", "replace")
    grep = {needle: needle in text for needle in matches}
    found = ""
    if extract:
        match = codec_safe_compile(extract).search(text)
        if match:
            found = match.group(match.lastindex or 0)
    return grep, found


# ---------------------------------------------------------------------- engine


@dataclass(slots=True)
class AttackHandle:
    total: int
    _pause: asyncio.Event
    _loop: asyncio.AbstractEventLoop
    _task: asyncio.Task | None = None
    paused: bool = False
    stopped: bool = False
    finished: bool = False

    def pause(self) -> None:
        self.paused = True
        self._loop.call_soon_threadsafe(self._pause.clear)

    def resume(self) -> None:
        self.paused = False
        self._loop.call_soon_threadsafe(self._pause.set)

    def stop(self) -> None:
        self.stopped = True

        def cancel() -> None:
            if self._task is not None:
                self._task.cancel()

        if not self._loop.is_closed():
            self._loop.call_soon_threadsafe(cancel)


class IntruderEngine:
    """Runs attacks on a private event-loop thread, streaming results to a callback."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, name="hastavex-intruder", daemon=True
        )
        self._thread.start()

    def start(
        self,
        config: AttackConfig,
        on_result: Callable[[AttackResult], None],
        on_finished: Callable[[str | None], None],
    ) -> AttackHandle:
        """Begin an attack. Callbacks run on the engine thread; marshal them to the GUI."""
        config.validate()
        pause = asyncio.Event()
        handle = AttackHandle(total=config.total(), _pause=pause, _loop=self._loop)

        def schedule() -> None:
            pause.set()
            handle._task = self._loop.create_task(self._run(config, handle, on_result, on_finished))

        self._loop.call_soon_threadsafe(schedule)
        return handle

    async def _run(
        self,
        config: AttackConfig,
        handle: AttackHandle,
        on_result: Callable[[AttackResult], None],
        on_finished: Callable[[str | None], None],
    ) -> None:
        semaphore = asyncio.Semaphore(config.concurrency)
        error: str | None = None
        tasks: set[asyncio.Task] = set()

        async def worker(index: int, values: list[str | None]) -> None:
            try:
                await handle._pause.wait()
                text = config.template.build(values)
                result = await send_request(config.target, text, config.options)
                grep, extract = analyse(result, config.grep_match, config.grep_extract)
                payloads = [v for v in values if v is not None]
                on_result(AttackResult(index, payloads, result, grep, extract, text))
                if config.delay:
                    await asyncio.sleep(config.delay)
            finally:
                semaphore.release()

        try:
            for index, values in enumerate(config.combinations()):
                await handle._pause.wait()
                await semaphore.acquire()  # released by the worker; bounds in-flight requests
                task = self._loop.create_task(worker(index, values))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
            if tasks:
                await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()
            error = "stopped"
        except Exception as exc:  # noqa: BLE001 - reported to the UI, never crashes the loop
            error = f"{type(exc).__name__}: {exc}"
        finally:
            handle.finished = True
            on_finished(error)

    def close(self) -> None:
        """Stop the engine thread. Safe to call more than once."""
        if self._loop.is_closed():
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)
        self._loop.close()
