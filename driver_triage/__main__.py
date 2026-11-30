"""``python -m driver_triage``: headless batch triage (see :mod:`driver_triage.cli`)."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
