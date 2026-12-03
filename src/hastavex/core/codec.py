"""Byte transforms used by the Decoder: encodings, compression and hashes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

import brotli

Kind = Literal["decode", "encode", "hash"]


class CodecError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Transform:
    id: str
    label: str
    kind: Kind
    func: Callable[[bytes], bytes]

    @property
    def title(self) -> str:
        """E.g. "Base64 decode", "SHA-256 hash"."""
        return f"{self.label} {self.kind}"

    def __call__(self, data: bytes) -> bytes:
        try:
            return self.func(data)
        except CodecError:
            raise
        except (ValueError, binascii.Error, zlib.error, brotli.error, EOFError, OSError) as exc:
            raise CodecError(f"{self.title} failed: {exc}") from None


# ---------------------------------------------------------------------- encoders / decoders

_URL_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")


def url_encode(data: bytes) -> bytes:
    """Percent-encode everything except RFC 3986 unreserved characters."""
    return b"".join(bytes([b]) if b in _URL_SAFE else b"%%%02X" % b for b in data)


def url_encode_all(data: bytes) -> bytes:
    return b"".join(b"%%%02X" % b for b in data)


_PERCENT = re.compile(rb"%([0-9A-Fa-f]{2})")


def url_decode(data: bytes) -> bytes:
    """Decode %XX escapes; malformed escapes and ``+`` are left as they are."""
    return _PERCENT.sub(lambda m: bytes([int(m.group(1), 16)]), data)


def _b64_normalise(data: bytes) -> bytes:
    data = re.sub(rb"\s+", b"", data).rstrip(b"=")
    if len(data) % 4 == 1:
        raise CodecError("Base64 decode failed: invalid length")
    return data + b"=" * (-len(data) % 4)


def base64_decode(data: bytes) -> bytes:
    """Lenient: ignores whitespace and missing padding, accepts the URL-safe alphabet."""
    data = _b64_normalise(data).replace(b"-", b"+").replace(b"_", b"/")
    return base64.b64decode(data, validate=True)


def base64url_encode(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


_HEX_NOISE = re.compile(rb"0x|\\x|[\s:,-]", re.IGNORECASE)


def hex_decode(data: bytes) -> bytes:
    """Accepts ``deadbeef``, ``de ad be ef``, ``de:ad``, ``0xde 0xad`` and ``\\xde\\xad``."""
    return binascii.unhexlify(_HEX_NOISE.sub(b"", data))


_HTML_NAMED = {"<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#x27;"}


def html_encode(data: bytes) -> bytes:
    """Escape markup characters and any non-ASCII character as numeric entities."""
    text = data.decode("utf-8", "surrogateescape")
    out = []
    for char in text:
        code = ord(char)
        if char in _HTML_NAMED:
            out.append(_HTML_NAMED[char])
        elif 0xDC80 <= code <= 0xDCFF:  # an undecodable byte: keep it raw
            out.append(char)
        elif code > 0x7E:
            out.append(f"&#x{code:x};")
        else:
            out.append(char)
    return "".join(out).encode("utf-8", "surrogateescape")


def html_decode(data: bytes) -> bytes:
    text = data.decode("utf-8", "surrogateescape")
    return html.unescape(text).encode("utf-8", "surrogateescape")


def unicode_escape(data: bytes) -> bytes:
    """Every character becomes ``\\uXXXX`` (UTF-16 surrogate pairs above the BMP)."""
    text = data.decode("utf-8", "surrogateescape")
    out = []
    for char in text:
        code = ord(char)
        if 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif code > 0xFFFF:
            code -= 0x10000
            out.append(f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out).encode("ascii")


_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})")
_SURROGATE_PAIR = re.compile("[\ud800-\udbff][\udc00-\udfff]")


def unicode_unescape(data: bytes) -> bytes:
    """Decode ``\\uXXXX`` (including surrogate pairs), ``\\UXXXXXXXX`` and ``\\xXX``."""
    text = data.decode("utf-8", "surrogateescape")

    def replace(match: re.Match[str]) -> str:
        code = int(next(g for g in match.groups() if g), 16)
        if match.group(3):
            return chr(0xDC00 + code) if code > 0x7F else chr(code)
        if code > 0x10FFFF:
            raise CodecError(f"Unicode unescape failed: invalid code point {code:#x}")
        return chr(code)

    text = _SURROGATE_PAIR.sub(
        lambda m: chr(0x10000 + ((ord(m[0][0]) - 0xD800) << 10) + (ord(m[0][1]) - 0xDC00)),
        _ESCAPE.sub(replace, text),
    )
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raise CodecError("Unicode unescape failed: unpaired surrogate escape") from None


def gzip_compress(data: bytes) -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    return compressor.compress(data) + compressor.flush()


def gzip_decompress(data: bytes) -> bytes:
    return zlib.decompress(data, 47)  # 32 + 15: gzip or zlib header


def deflate_decompress(data: bytes) -> bytes:
    """zlib-wrapped deflate, falling back to raw deflate (both appear as "deflate" on the wire)."""
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -15)


def _hash(name: str) -> Callable[[bytes], bytes]:
    return lambda data: hashlib.new(name, data).hexdigest().encode()


TRANSFORMS: dict[str, Transform] = {
    t.id: t
    for t in (
        Transform("url-decode", "URL", "decode", url_decode),
        Transform("html-decode", "HTML", "decode", html_decode),
        Transform("base64-decode", "Base64", "decode", base64_decode),
        Transform("base64url-decode", "Base64URL", "decode", base64_decode),
        Transform("hex-decode", "Hex", "decode", hex_decode),
        Transform("unicode-decode", "Unicode escapes", "decode", unicode_unescape),
        Transform("gzip-decode", "Gzip", "decode", gzip_decompress),
        Transform("deflate-decode", "Deflate", "decode", deflate_decompress),
        Transform("brotli-decode", "Brotli", "decode", brotli.decompress),
        Transform("url-encode", "URL", "encode", url_encode),
        Transform("url-all-encode", "URL (all characters)", "encode", url_encode_all),
        Transform("html-encode", "HTML", "encode", html_encode),
        Transform("base64-encode", "Base64", "encode", base64.b64encode),
        Transform("base64url-encode", "Base64URL", "encode", base64url_encode),
        Transform("hex-encode", "Hex", "encode", binascii.hexlify),
        Transform("unicode-encode", "Unicode escapes", "encode", unicode_escape),
        Transform("gzip-encode", "Gzip", "encode", gzip_compress),
        Transform("deflate-encode", "Deflate", "encode", zlib.compress),
        Transform("brotli-encode", "Brotli", "encode", brotli.compress),
        Transform("md5-hash", "MD5", "hash", _hash("md5")),
        Transform("sha1-hash", "SHA-1", "hash", _hash("sha1")),
        Transform("sha256-hash", "SHA-256", "hash", _hash("sha256")),
        Transform("sha512-hash", "SHA-512", "hash", _hash("sha512")),
    )
}


def transforms_of(kind: Kind) -> list[Transform]:
    return [t for t in TRANSFORMS.values() if t.kind == kind]


def apply(transform_id: str, data: bytes) -> bytes:
    try:
        transform = TRANSFORMS[transform_id]
    except KeyError:
        raise CodecError(f"Unknown transform: {transform_id}") from None
    return transform(data)


# ---------------------------------------------------------------------- smart decode


def looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / len(text) >= 0.95


_COMPRESSED_MAGIC = {
    b"\x1f\x8b": "gzip-decode",
    b"\x78\x01": "deflate-decode",
    b"\x78\x5e": "deflate-decode",
    b"\x78\x9c": "deflate-decode",
    b"\x78\xda": "deflate-decode",
}
_BASE64_CHARS = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}")
_HEX_CHARS = re.compile(rb"(?:[0-9a-fA-F]{2})+")
_HTML_ENTITY = re.compile(rb"&(?:#[0-9]+|#x[0-9a-fA-F]+|[a-zA-Z]+);")


def _candidates(data: bytes) -> list[str]:
    stripped = data.strip()
    found = []
    for magic, transform_id in _COMPRESSED_MAGIC.items():
        if data.startswith(magic):
            found.append(transform_id)
    if _PERCENT.search(data):
        found.append("url-decode")
    if _HTML_ENTITY.search(data):
        found.append("html-decode")
    if _ESCAPE.search(data.decode("utf-8", "replace")):
        found.append("unicode-decode")
    if len(stripped) >= 4 and _HEX_CHARS.fullmatch(stripped):
        found.append("hex-decode")
    if len(stripped) >= 4 and _BASE64_CHARS.fullmatch(stripped):
        found.append("base64-decode")
    return found


def _plausible(transform_id: str, decoded: bytes) -> bool:
    if transform_id in ("gzip-decode", "deflate-decode"):
        return True
    if transform_id in ("hex-decode", "base64-decode"):
        return looks_like_text(decoded) or decoded[:2] in _COMPRESSED_MAGIC
    return True


def smart_decode(data: bytes, max_steps: int = 10) -> list[tuple[str, bytes]]:
    """Repeatedly apply the most plausible decoding. Returns ``[(transform_id, output), ...]``."""
    steps: list[tuple[str, bytes]] = []
    seen = {data}
    while len(steps) < max_steps:
        for transform_id in _candidates(data):
            try:
                decoded = apply(transform_id, data.strip())
            except CodecError:
                continue
            if decoded not in seen and _plausible(transform_id, decoded):
                break
        else:
            return steps
        steps.append((transform_id, decoded))
        seen.add(decoded)
        data = decoded
    return steps


# ---------------------------------------------------------------------- display helpers


def to_hex_view(data: bytes, per_line: int = 16) -> str:
    return "\n".join(data[i : i + per_line].hex(" ") for i in range(0, len(data), per_line))
