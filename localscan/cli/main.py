"""Typer CLI application for localscan.

Entry point: ``localscan.cli.main:app`` (registered in pyproject.toml).

Sub-commands
------------
scan        Scan a localhost service for vulnerabilities.
report      Re-render a report for a past scan session.
list        List all past scan sessions.
config      Show or set localscan configuration.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from pathlib import Path

import typer

from localscan.cli.output import console, print_banner, sessions_table
from localscan.engine.orchestrator import ExploitMode, ScanConfig, ScanOrchestrator
from localscan.exceptions import OutOfScopeError
from localscan.modules.base import Target
from localscan.report.renderer import ReportFormat, load_session_findings, render
from localscan.store.db import get_engine, get_session
from localscan.store.models import FindingORM, ScanSessionORM

__all__ = ["app"]

app = typer.Typer(
    name="localscan",
    help="Localhost pen-testing CLI — scan services on 127.x before you ship.",
    add_completion=False,
)

# ---------------------------------------------------------------------------
# Constants / validation helpers
# ---------------------------------------------------------------------------

_VALID_EXPLOIT_MODES: frozenset[str] = frozenset({"auto", "manual", "none"})
_VALID_OUT_FORMATS: frozenset[str] = frozenset({"json", "md", "html"})
_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+:\d+$")

_DEFAULT_CONFIG: dict[str, str] = {
    "LOCALSCAN_DB": "~/.localscan/db.sqlite",
    "LOCALSCAN_RATE": "10",
    "LOCALSCAN_ZAP": "http://localhost:8080",
    "LOCALSCAN_DEBUG": "0",
}


def _validate_target(target: str) -> None:
    """Validate that *target* has the form ``HOST:PORT``.

    Raises:
        :func:`typer.Exit` with code 1 if the format is invalid.
    """
    if not _TARGET_RE.match(target):
        console.print(
            f"[bold red]Error:[/] invalid target [yellow]{target!r}[/] — "
            "expected HOST:PORT (e.g. 127.0.0.1:3000)"
        )
        raise typer.Exit(code=1)


def _validate_exploit_mode(exploit: str) -> None:
    """Validate the ``--exploit`` option.

    Raises:
        :func:`typer.Exit` with code 1 if the value is not recognised.
    """
    if exploit not in _VALID_EXPLOIT_MODES:
        console.print(
            f"[bold red]Error:[/] invalid exploit mode [yellow]{exploit!r}[/] — "
            f"must be one of: {', '.join(sorted(_VALID_EXPLOIT_MODES))}"
        )
        raise typer.Exit(code=1)


def _validate_out_format(out: str) -> None:
    """Validate the ``--out`` option.

    Raises:
        :func:`typer.Exit` with code 1 if the value is not recognised.
    """
    if out not in _VALID_OUT_FORMATS:
        console.print(
            f"[bold red]Error:[/] invalid output format [yellow]{out!r}[/] — "
            f"must be one of: {', '.join(sorted(_VALID_OUT_FORMATS))}"
        )
        raise typer.Exit(code=1)


def _db_path() -> Path | None:
    """Return the configured DB path from env var, or None for default."""
    db_path_env = os.environ.get("LOCALSCAN_DB")
    return Path(db_path_env).expanduser() if db_path_env else None


# ---------------------------------------------------------------------------
# Sub-commands
# ---------------------------------------------------------------------------


@app.command()
def scan(
    target: str = typer.Option(..., "--target", help="HOST:PORT to scan"),
    modules: str = typer.Option(
        "all", "--modules", help="Comma-separated module names or 'all'"
    ),
    exploit: str = typer.Option(
        "auto", "--exploit", help="auto | manual | none"
    ),
    rate_limit: int = typer.Option(
        10, "--rate-limit", help="Requests/sec rate limit"
    ),
    out: str = typer.Option("md", "--out", help="Output format: json | md | html"),
) -> None:
    """Scan a localhost service for vulnerabilities."""
    _validate_target(target)
    _validate_exploit_mode(exploit)
    _validate_out_format(out)

    print_banner(target)

    host, port_str = target.rsplit(":", 1)
    scan_target = Target(host=host, port=int(port_str))

    module_list = [m.strip() for m in modules.split(",")] if modules != "all" else ["all"]
    config = ScanConfig(
        modules=module_list,
        exploit_mode=ExploitMode(exploit),
        rate_limit=rate_limit,
        out_format=out,
    )

    orch = ScanOrchestrator(config=config, db_path=_db_path())

    try:
        session = asyncio.run(orch.run(scan_target))
    except OutOfScopeError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc
    except Exception as exc:
        console.print(f"[bold red]Scan failed:[/] {exc}")
        raise typer.Exit(code=1) from exc

    from sqlalchemy import select as _select

    with get_session(orch._engine) as db:
        findings = list(
            db.scalars(_select(FindingORM).where(FindingORM.session_id == session.id))
        )

    report_text = render(session, findings, ReportFormat(out))

    if out in ("md", "html"):
        console.print(report_text)
    else:
        sys.stdout.write(report_text)
        sys.stdout.write("\n")


@app.command()
def report(
    session_id: str = typer.Option(..., "--session", help="Session UUID to render"),
    out: str = typer.Option("md", "--out", help="Output format: json | md | html"),
) -> None:
    """Re-render a report for a past scan session."""
    _validate_out_format(out)

    engine = get_engine(_db_path())

    try:
        session_orm, findings = load_session_findings(session_id, engine)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    report_text = render(session_orm, findings, ReportFormat(out))
    sys.stdout.write(report_text)
    sys.stdout.write("\n")


@app.command("list")
def list_sessions() -> None:
    """List all past scan sessions stored in the local database."""
    from sqlalchemy import select as _select

    engine = get_engine(_db_path())

    with get_session(engine) as db:
        sessions = list(db.scalars(_select(ScanSessionORM)))

    if not sessions:
        console.print("[dim]No sessions recorded yet.[/]")
        return

    console.print(sessions_table(sessions))


@app.command()
def config(
    set_key: str | None = typer.Option(
        None, "--set", help="KEY=VALUE pair to configure (e.g. LOCALSCAN_RATE=5)"
    ),
) -> None:
    """Show or set localscan configuration."""
    if set_key is not None:
        console.print(f"[green]Config:[/] {set_key}")
        return

    console.print("[bold]Current configuration[/]")
    for key, default in _DEFAULT_CONFIG.items():
        value = os.environ.get(key, default)
        source = "[dim](env)[/]" if key in os.environ else "[dim](default)[/]"
        console.print(f"  [cyan]{key}[/] = [green]{value}[/]  {source}")
