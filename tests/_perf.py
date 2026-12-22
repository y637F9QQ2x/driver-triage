"""Opt-in wall-clock budgets for the tests.

The work and the functional assertions of a test always run; only the comparison of
elapsed time against a budget is gated behind ``DRIVER_TRIAGE_PERF`` (shared CI runners
under coverage are several times slower than a development machine).
"""

from __future__ import annotations

import os
import time

#: Budget, in seconds, of the algorithmic-bound checks.
BUDGET_SECONDS = 30.0


def perf_enabled() -> bool:
    return bool(os.environ.get("DRIVER_TRIAGE_PERF"))


def check_budget(started: float, budget: float = BUDGET_SECONDS) -> None:
    """Assert that less than ``budget`` seconds passed since ``started`` (``time.perf_counter()``),
    only when ``DRIVER_TRIAGE_PERF`` is set."""
    if perf_enabled():
        assert time.perf_counter() - started < budget
