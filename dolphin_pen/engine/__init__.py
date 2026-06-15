"""dolphin_pen engine: ScopeGuard, RateLimiter, ScanConfig, ScanOrchestrator.

Public names are resolved lazily (PEP 562) so that importing lightweight
submodules such as :mod:`dolphin_pen.engine.ratelimit` or
:mod:`dolphin_pen.engine.subprocess` does not pull in the orchestrator (which
imports the scanner/exploit modules and would otherwise create an import
cycle).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dolphin_pen.engine.orchestrator import (
        ExploitMode,
        RateLimiter,
        ScanConfig,
        ScanOrchestrator,
        ScopeGuard,
    )

__all__ = [
    "ScopeGuard",
    "RateLimiter",
    "ScanConfig",
    "ExploitMode",
    "ScanOrchestrator",
]


def __getattr__(name: str) -> Any:
    """Lazily resolve public names from :mod:`dolphin_pen.engine.orchestrator`."""
    if name in __all__:
        from dolphin_pen.engine import orchestrator

        return getattr(orchestrator, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
