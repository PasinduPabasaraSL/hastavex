"""Hastavex - an open-source web security testing toolkit."""

__version__ = "0.1.0"
APP_NAME = "Hastavex"


def main() -> int:
    from hastavex.app import run

    return run()
