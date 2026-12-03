from pathlib import Path

from mitmproxy import certs

DEFAULT_CONFDIR = Path("~/.hastavex").expanduser()
CA_BASENAME = "mitmproxy"
CA_KEY_SIZE = 2048


def ensure_ca(confdir: Path = DEFAULT_CONFDIR) -> Path:
    """Create the interception CA if it does not exist yet and return its PEM path."""
    confdir.mkdir(parents=True, exist_ok=True)
    certs.CertStore.from_store(confdir, CA_BASENAME, CA_KEY_SIZE)
    return ca_cert_path(confdir, "pem")


def ca_cert_path(confdir: Path = DEFAULT_CONFDIR, fmt: str = "pem") -> Path:
    """Path of the public CA certificate. ``fmt`` is ``pem``, ``cer`` (PEM, Android) or ``p12``."""
    return confdir / f"{CA_BASENAME}-ca-cert.{fmt}"
