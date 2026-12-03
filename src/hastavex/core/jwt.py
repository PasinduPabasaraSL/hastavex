"""JSON Web Token inspection and tampering (no signature libraries required)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

HMAC_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
NONE_VARIANTS = ("none", "None", "NONE", "nOnE")
TIME_CLAIMS = {"exp": "Expires", "nbf": "Not before", "iat": "Issued at"}


class JwtError(ValueError):
    pass


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    text = text.strip()
    if len(text) % 4 == 1:
        raise JwtError("Invalid base64url segment length")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise JwtError(f"Invalid base64url: {exc}") from None


def _json_segment(segment: str, name: str) -> dict[str, Any]:
    try:
        value = json.loads(b64url_decode(segment))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JwtError(f"{name} is not valid JSON: {exc}") from None
    if not isinstance(value, dict):
        raise JwtError(f"{name} is not a JSON object")
    return value


@dataclass(frozen=True, slots=True)
class Jwt:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes
    signing_input: str
    """``base64url(header).base64url(payload)`` exactly as it appeared in the token."""

    @property
    def algorithm(self) -> str:
        return str(self.header.get("alg", ""))

    @classmethod
    def parse(cls, token: str) -> Jwt:
        token = "".join(token.split())
        if token.lower().startswith("bearer"):
            token = token[6:]
        parts = token.split(".")
        if len(parts) != 3:
            raise JwtError(f"A JWT has 3 dot-separated parts, found {len(parts)}")
        header = _json_segment(parts[0], "Header")
        payload = _json_segment(parts[1], "Payload")
        return cls(header, payload, b64url_decode(parts[2]), f"{parts[0]}.{parts[1]}")

    def time_claims(self, now: datetime | None = None) -> list[str]:
        """Human-readable ``exp``/``nbf``/``iat`` lines (UTC), flagging expired tokens."""
        now = now or datetime.now(UTC)
        lines = []
        for claim, label in TIME_CLAIMS.items():
            value = self.payload.get(claim)
            if not isinstance(value, int | float) or isinstance(value, bool):
                continue
            try:
                when = datetime.fromtimestamp(value, UTC)
            except (OverflowError, OSError, ValueError):
                lines.append(f"{label}: {value} (out of range)")
                continue
            note = ""
            if claim == "exp":
                note = " - EXPIRED" if when < now else " - valid"
            elif claim == "nbf" and when > now:
                note = " - not yet valid"
            lines.append(f"{label}: {when:%Y-%m-%d %H:%M:%S} UTC{note}")
        return lines


def encode_segment(value: dict[str, Any]) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode())


def hmac_signature(signing_input: str, algorithm: str, secret: bytes) -> bytes:
    try:
        digest = HMAC_ALGORITHMS[algorithm]
    except KeyError:
        raise JwtError(f"Not an HMAC algorithm: {algorithm or '(missing)'}") from None
    return hmac.new(secret, signing_input.encode("ascii"), digest).digest()


def build(header: dict[str, Any], payload: dict[str, Any], signature: bytes = b"") -> str:
    return f"{encode_segment(header)}.{encode_segment(payload)}.{b64url_encode(signature)}"


def sign(header: dict[str, Any], payload: dict[str, Any], secret: bytes) -> str:
    """Sign with the HMAC algorithm named in ``header["alg"]``."""
    signing_input = f"{encode_segment(header)}.{encode_segment(payload)}"
    signature = hmac_signature(signing_input, str(header.get("alg", "")), secret)
    return f"{signing_input}.{b64url_encode(signature)}"


def verify_secret(token: Jwt, secret: bytes) -> bool:
    expected = hmac_signature(token.signing_input, token.algorithm, secret)
    return hmac.compare_digest(expected, token.signature)


def none_variants(header: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    """Unsigned tokens with each spelling of ``alg: none`` (signature segment left empty)."""
    return [build({**header, "alg": alg}, payload) for alg in NONE_VARIANTS]
