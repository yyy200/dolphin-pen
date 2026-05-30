"""Rich terminal output helpers for the dolphin_pen CLI.

All terminal output from the CLI must go through this module.
Never use ``print()`` anywhere in the CLI layer — use :data:`console`
or one of the helper functions defined here.
"""

from __future__ import annotations

import os
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

__all__ = [
    "console",
    "SEVERITY_STYLE",
    "severity_badge",
    "findings_table",
    "sessions_table",
    "print_banner",
]

console = Console()

SEVERITY_STYLE: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "blue",
    "INFO": "dim",
}


def severity_badge(severity: str) -> str:
    """Return a Rich markup severity badge string.

    Args:
        severity: One of ``CRITICAL``, ``HIGH``, ``MEDIUM``, ``LOW``, ``INFO``.

    Returns:
        A string with Rich markup tags that will render the severity label
        in the appropriate colour when passed to :func:`rich.console.Console.print`.
    """
    style = SEVERITY_STYLE.get(severity, "white")
    return f"[{style}]{severity}[/]"


def findings_table(findings: list[Any]) -> Table:
    """Build a Rich :class:`~rich.table.Table` from a list of finding-like objects.

    Each object in *findings* must expose the attributes ``severity``,
    ``title``, ``module``, and ``cvss``.  Rows are sorted by ``cvss``
    descending so the most critical findings appear first.

    Args:
        findings: A list of objects (e.g. :class:`~dolphin_pen.modules.base.RawFinding`
            or :class:`~dolphin_pen.store.models.FindingORM`) that carry the
            four required attributes.

    Returns:
        A configured :class:`~rich.table.Table` ready to be passed to
        :data:`console`.print.
    """
    table = Table(box=box.SIMPLE_HEAD, show_lines=False)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Title")
    table.add_column("Module", style="dim")
    table.add_column("CVSS", justify="right", width=6)

    for f in sorted(findings, key=lambda x: x.cvss, reverse=True):
        table.add_row(
            severity_badge(f.severity),
            f.title,
            f.module,
            f"{f.cvss:.1f}",
        )
    return table


def sessions_table(sessions: list[Any]) -> Table:
    """Build a Rich :class:`~rich.table.Table` from a list of session-like objects.

    Each object in *sessions* must expose the attributes ``id``, ``target``,
    ``status``, ``started_at``, and optionally ``findings`` (an integer count
    or a sequence whose length is used).

    Args:
        sessions: A list of objects (e.g.
            :class:`~dolphin_pen.store.models.ScanSessionORM`) with the required
            attributes.

    Returns:
        A configured :class:`~rich.table.Table` ready to be passed to
        :data:`console`.print.
    """
    table = Table(box=box.SIMPLE_HEAD, show_lines=False)
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Target")
    table.add_column("Status", justify="center", width=10)
    table.add_column("Started", style="dim")
    table.add_column("Findings", justify="right", width=8)

    for s in sessions:
        status_style = {
            "complete": "green",
            "running": "yellow",
            "error": "red",
        }.get(str(getattr(s, "status", "")).lower(), "white")

        findings_count = getattr(s, "findings", 0)
        if not isinstance(findings_count, int):
            try:
                findings_count = len(findings_count)
            except TypeError:
                findings_count = 0

        started = getattr(s, "started_at", "")
        if hasattr(started, "isoformat"):
            started = started.isoformat(sep=" ", timespec="seconds")

        table.add_row(
            str(s.id),
            str(s.target),
            f"[{status_style}]{s.status}[/]",
            str(started),
            str(findings_count),
        )
    return table


def print_banner(target: str, version: str = "0.1") -> None:
    """Print the dolphin_pen header banner to the terminal.

    Args:
        target: The ``host:port`` string currently being scanned.
        version: The dolphin_pen version string (default ``"0.1"``).
    """
    try:
        width = os.get_terminal_size().columns
    except (AttributeError, ValueError, OSError):
        width = 80
    rule_char = "─"
    rule = rule_char * min(width, 80)

    console.print(
        Panel.fit(
            f"[bold cyan]dolphin_pen[/] [dim]v{version}[/]  "
            f"[bold]target:[/] [green]{target}[/]",
            border_style="cyan",
        )
    )
    console.print(f"[dim]{rule}[/]")
