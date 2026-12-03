"""Word- and byte-level diffs for the Comparer."""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Literal

Mode = Literal["words", "bytes"]
Tag = Literal["equal", "replace", "delete", "insert"]

MAX_FINE_TOKENS = 20_000
"""Changed line blocks larger than this are reported as one change instead of diffed finely."""

_WORD = re.compile(r"\s+|\w+|[^\w\s]", re.UNICODE)


@dataclass(frozen=True, slots=True)
class Segment:
    tag: Tag
    a: str
    b: str


@dataclass(frozen=True, slots=True)
class DiffResult:
    segments: list[Segment]

    @property
    def changes(self) -> list[Segment]:
        return [s for s in self.segments if s.tag != "equal"]

    @property
    def identical(self) -> bool:
        return not self.changes

    def counts(self) -> dict[str, int]:
        counts = {"replace": 0, "delete": 0, "insert": 0}
        for segment in self.changes:
            counts[segment.tag] += 1
        return counts


def as_text(data: bytes, mode: Mode) -> str:
    """Text to diff: UTF-8 for words; one character per byte (Latin-1) for bytes."""
    if mode == "bytes":
        return data.decode("latin-1")
    return data.decode("utf-8", "replace")


def display_bytes(text: str) -> str:
    """Make Latin-1 decoded bytes printable without changing their length."""
    return "".join(c if c.isprintable() or c in "\n\t" else "·" for c in text)


def _tokens(text: str, mode: Mode) -> list[str]:
    return list(text) if mode == "bytes" else _WORD.findall(text)


def _merge(segments: list[Segment]) -> list[Segment]:
    merged: list[Segment] = []
    for segment in segments:
        if not segment.a and not segment.b:
            continue
        if merged and merged[-1].tag == segment.tag:
            last = merged[-1]
            merged[-1] = Segment(last.tag, last.a + segment.a, last.b + segment.b)
        elif merged and {merged[-1].tag, segment.tag} <= {"replace", "delete", "insert"}:
            last = merged[-1]
            merged[-1] = Segment("replace", last.a + segment.a, last.b + segment.b)
        else:
            merged.append(segment)
    return merged


def _opcodes(a: list[str], b: list[str]) -> list[Segment]:
    matcher = SequenceMatcher(None, a, b, autojunk=False)
    return [
        Segment(tag, "".join(a[i1:i2]), "".join(b[j1:j2]))
        for tag, i1, i2, j1, j2 in matcher.get_opcodes()
    ]


def diff(a: bytes, b: bytes, mode: Mode = "words") -> DiffResult:
    """Line-level diff first, then a word or byte diff inside each changed block."""
    text_a, text_b = as_text(a, mode), as_text(b, mode)
    segments: list[Segment] = []
    for block in _opcodes(text_a.splitlines(keepends=True), text_b.splitlines(keepends=True)):
        if block.tag != "replace":
            segments.append(block)
            continue
        tokens_a, tokens_b = _tokens(block.a, mode), _tokens(block.b, mode)
        if len(tokens_a) + len(tokens_b) > MAX_FINE_TOKENS:
            segments.append(block)
        else:
            segments.extend(_opcodes(tokens_a, tokens_b))
    return DiffResult(_merge(segments))
