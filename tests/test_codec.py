import base64
import gzip
import zlib
from datetime import UTC, datetime

import brotli
import pytest

from hastavex.core import jwt
from hastavex.core.codec import (
    TRANSFORMS,
    CodecError,
    apply,
    looks_like_text,
    smart_decode,
    to_hex_view,
    transforms_of,
)
from hastavex.core.diff import diff, display_bytes

SAMPLE = "héllo <wörld> & 'friends' 😀\n".encode() + b"\x00\xff"


@pytest.mark.parametrize(
    "name", ["url", "html", "base64", "base64url", "hex", "unicode", "gzip", "deflate", "brotli"]
)
def test_round_trips(name):
    encoded = apply(f"{name}-encode", SAMPLE)
    assert apply(f"{name}-decode", encoded) == SAMPLE


def test_encodings_match_common_tools():
    assert apply("url-encode", b"a b/c?d=e~") == b"a%20b%2Fc%3Fd%3De~"
    assert apply("url-all-encode", b"ab") == b"%61%62"
    assert apply("url-decode", b"%41%zz+%4") == b"A%zz+%4"
    assert apply("html-encode", "<a href='x'>é".encode()) == (b"&lt;a href=&#x27;x&#x27;&gt;&#xe9;")
    assert apply("html-decode", b"&lt;&#65;&#x42;&amp;&copy;") == "<AB&©".encode()
    assert apply("unicode-encode", "A😀".encode()) == rb"\u0041\ud83d\ude00"
    assert apply("unicode-decode", rb"\u0041\ud83d\ude00\x41\U0001F600") == "A😀A😀".encode()
    assert apply("base64url-encode", b"\xfb\xff") == b"-_8"
    assert apply("md5-hash", b"abc") == b"900150983cd24fb0d6963f7d28e17f72"
    assert apply("sha256-hash", b"")[:16] == b"e3b0c44298fc1c14"
    assert len(transforms_of("hash")) == 4
    assert TRANSFORMS["sha512-hash"].title == "SHA-512 hash"


def test_lenient_decoders():
    assert apply("base64-decode", b" aGVs\nbG8 ") == b"hello"
    assert apply("base64-decode", b"-_8") == b"\xfb\xff"
    assert apply("hex-decode", b"0x68 0x69") == b"hi"
    assert apply("hex-decode", rb"\x68\x69") == b"hi"
    assert apply("hex-decode", b"68:69") == b"hi"
    assert apply("gzip-decode", zlib.compress(b"zlib too")) == b"zlib too"
    raw = zlib.compressobj(wbits=-15)
    assert apply("deflate-decode", raw.compress(b"raw") + raw.flush()) == b"raw"


@pytest.mark.parametrize(
    "transform, data",
    [
        ("base64-decode", b"a"),
        ("base64-decode", b"@@@@"),
        ("hex-decode", b"abc"),
        ("gzip-decode", b"not gzip"),
        ("brotli-decode", b"not brotli"),
        ("unicode-decode", rb"\ud800"),
        ("nope", b""),
    ],
)
def test_errors_raise_codec_error(transform, data):
    with pytest.raises(CodecError):
        apply(transform, data)


def test_smart_decode_peels_layers():
    inner = b'{"user": "admin"}'
    layered = base64.b64encode(gzip.compress(inner)).decode()
    layered = "token=" + layered.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    steps = smart_decode(layered.encode())
    assert [s for s, _ in steps] == ["url-decode"]
    payload = steps[-1][1].split(b"=", 1)[1]
    steps = smart_decode(payload)
    assert [s for s, _ in steps] == ["base64-decode", "gzip-decode"]
    assert steps[-1][1] == inner

    assert [s for s, _ in smart_decode(b"68656c6c6f20776f726c64")] == ["hex-decode"]
    assert [s for s, _ in smart_decode(b"&lt;script&gt;")] == ["html-decode"]
    assert smart_decode(b"plain words") == []
    assert smart_decode(b"1234") == []
    assert smart_decode(brotli.compress(b"x")) == []


def test_text_and_hex_helpers():
    assert looks_like_text("tab\tand ünïcode\n".encode())
    assert not looks_like_text(b"\x00\x01\x02")
    assert not looks_like_text(b"")
    assert to_hex_view(bytes(range(18))) == (
        "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f\n10 11"
    )


# ---------------------------------------------------------------------- JWT

SECRET = b"secret"
TOKEN = jwt.sign({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 1_000_000_000}, SECRET)


def test_jwt_parse_and_verify():
    token = jwt.Jwt.parse(f"Bearer {TOKEN}")
    assert token.header == {"alg": "HS256", "typ": "JWT"}
    assert token.payload["sub"] == "alice"
    assert jwt.verify_secret(token, SECRET)
    assert not jwt.verify_secret(token, b"wrong")
    claims = token.time_claims(datetime(2030, 1, 1, tzinfo=UTC))
    assert claims == ["Expires: 2001-09-09 01:46:40 UTC - EXPIRED"]


def test_jwt_known_vector():
    # https://jwt.io default example
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIi"
        "wiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    assert jwt.verify_secret(jwt.Jwt.parse(token), b"your-256-bit-secret")


def test_jwt_none_variants_and_resign():
    token = jwt.Jwt.parse(TOKEN)
    variants = jwt.none_variants(token.header, {**token.payload, "sub": "admin"})
    assert len(variants) == 4 and all(v.endswith(".") for v in variants)
    parsed = jwt.Jwt.parse(variants[0])
    assert parsed.algorithm == "none" and parsed.payload["sub"] == "admin"
    assert parsed.signature == b""

    resigned = jwt.Jwt.parse(jwt.sign({**token.header, "alg": "HS512"}, token.payload, b"k"))
    assert jwt.verify_secret(resigned, b"k") and len(resigned.signature) == 64
    with pytest.raises(jwt.JwtError):
        jwt.sign({"alg": "RS256"}, {}, b"k")


@pytest.mark.parametrize("bad", ["", "a.b", "a.b.c.d", "!!!.e30.", "e30.WzFd.", "bm90IGpzb24.e30."])
def test_jwt_parse_errors(bad):
    with pytest.raises(jwt.JwtError):
        jwt.Jwt.parse(bad)


# ---------------------------------------------------------------------- diff


def test_word_diff():
    a = b"HTTP/1.1 200 OK\nSet-Cookie: id=abc\nContent-Length: 10\n\nhello world"
    b = b"HTTP/1.1 200 OK\nSet-Cookie: id=xyz\nContent-Length: 10\n\nhello there world"
    result = diff(a, b, "words")
    assert [(s.tag, s.a, s.b) for s in result.changes] == [
        ("replace", "abc", "xyz"),
        ("insert", "", "there "),
    ]
    assert "".join(s.a for s in result.segments) == a.decode()
    assert "".join(s.b for s in result.segments) == b.decode()
    assert result.counts() == {"replace": 1, "delete": 0, "insert": 1}


def test_byte_diff_and_identical():
    result = diff(b"ab\x00d", b"ab\x01d", "bytes")
    assert [(s.tag, s.a, s.b) for s in result.changes] == [("replace", "\x00", "\x01")]
    assert display_bytes("a\x00\n") == "a·\n"
    assert diff(b"same", b"same").identical
    assert [s.tag for s in diff(b"", b"new").segments] == ["insert"]


def test_large_diff_is_fast():
    a = b"\n".join(b"line %d value %d" % (i, i) for i in range(20_000))
    b = a.replace(b"line 1234 value", b"line 1234 VALUE")
    changes = diff(a, b).changes
    assert [(c.a, c.b) for c in changes] == [("value", "VALUE")]
