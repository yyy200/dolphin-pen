"""Project-wide exception hierarchy."""

from __future__ import annotations

__all__ = [
    "LocalScanError",
    "OutOfScopeError",
    "ToolNotInstalledError",
    "ScanTimeoutError",
    "ModuleError",
]


class LocalScanError(Exception):
    """Base exception for all localscan errors."""


class OutOfScopeError(LocalScanError):
    """Raised when a target is outside the allowed localhost scope."""


class ToolNotInstalledError(LocalScanError):
    """Raised when a required external tool is not installed."""


class ScanTimeoutError(LocalScanError):
    """Raised when a scan operation exceeds its time limit."""


class ModuleError(LocalScanError):
    """Wraps an unexpected error from a scanner or exploit module."""

    def __init__(self, module: str, cause: Exception) -> None:
        """Initialise with the module name and underlying cause."""
        super().__init__(f"Module '{module}' failed: {cause}")
        self.module = module
        self.cause = cause
