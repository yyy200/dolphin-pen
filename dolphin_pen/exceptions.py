"""Project-wide exception hierarchy."""

from __future__ import annotations

__all__ = [
    "DolphinPenError",
    "OutOfScopeError",
    "ToolNotInstalledError",
    "ScanTimeoutError",
    "ModuleError",
]


class DolphinPenError(Exception):
    """Base exception for all dolphin_pen errors."""


class OutOfScopeError(DolphinPenError):
    """Raised when a target is outside the allowed localhost scope."""


class ToolNotInstalledError(DolphinPenError):
    """Raised when a required external tool is not installed."""


class ScanTimeoutError(DolphinPenError):
    """Raised when a scan operation exceeds its time limit."""


class ModuleError(DolphinPenError):
    """Wraps an unexpected error from a scanner or exploit module."""

    def __init__(self, module: str, cause: Exception) -> None:
        """Initialise with the module name and underlying cause."""
        super().__init__(f"Module '{module}' failed: {cause}")
        self.module = module
        self.cause = cause
