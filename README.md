# Hastavex

Open-source desktop toolkit for web application security testing, written in Python
(PySide6 + mitmproxy).

> Use Hastavex only against systems you own or are explicitly authorized to test.

## Development

```bash
uv sync              # create .venv and install dependencies
uv run hastavex      # launch the app (or: uv run python -m hastavex)
uv run pytest        # run tests
uv run ruff check .  # lint
```
