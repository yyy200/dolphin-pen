"""End-to-end integration test: spin up vuln_app, run a real scan.

Requires DOLPHIN_PEN_RUN_INTEGRATION=1 to run (skipped in CI).
The vulnerable Flask app is started on 127.0.0.1:15000 to avoid port
conflicts with anything already running on 5000.
"""

from __future__ import annotations

import os

import pytest

from dolphin_pen.engine.orchestrator import ExploitMode, ScanConfig, ScanOrchestrator
from dolphin_pen.modules.base import Target
from dolphin_pen.report.renderer import ReportFormat, render
from dolphin_pen.store.db import get_session
from dolphin_pen.store.models import FindingORM

INTEGRATION = os.environ.get("DOLPHIN_PEN_RUN_INTEGRATION", "0") == "1"

pytestmark = pytest.mark.skipif(
    not INTEGRATION,
    reason="Set DOLPHIN_PEN_RUN_INTEGRATION=1 to run integration tests",
)

_TEST_HOST = "127.0.0.1"
_TEST_PORT = 15000


@pytest.fixture(scope="module")
def vuln_server() -> None:
    """Start the deliberately vulnerable Flask app for the test module."""
    from tests.fixtures.vuln_app import run_app, stop_app

    run_app(host=_TEST_HOST, port=_TEST_PORT)
    yield
    stop_app()


@pytest.mark.asyncio
async def test_full_scan_creates_session(vuln_server: None, tmp_path: pytest.TempdirFactory) -> None:
    """Run a full scan and assert a session with findings is created."""
    db_path = tmp_path / "integration_test.db"
    config = ScanConfig(
        modules=["port", "http"],
        exploit_mode=ExploitMode.AUTO,
        rate_limit=20,
    )
    orch = ScanOrchestrator(config=config, db_path=db_path)
    target = Target(host=_TEST_HOST, port=_TEST_PORT)

    session = await orch.run(target)

    assert session.status == "complete"
    assert session.target == f"{_TEST_HOST}:{_TEST_PORT}"
    assert session.finished_at is not None


@pytest.mark.asyncio
async def test_full_scan_produces_findings(vuln_server: None, tmp_path: pytest.TempdirFactory) -> None:
    """Assert at least one finding is persisted after scanning vuln_app."""
    db_path = tmp_path / "integration_findings.db"
    config = ScanConfig(
        modules=["port", "http"],
        exploit_mode=ExploitMode.AUTO,
        rate_limit=20,
    )
    orch = ScanOrchestrator(config=config, db_path=db_path)
    target = Target(host=_TEST_HOST, port=_TEST_PORT)

    session = await orch.run(target)

    from sqlalchemy import select
    with get_session(orch._engine) as db:
        findings = list(
            db.scalars(select(FindingORM).where(FindingORM.session_id == session.id))
        )

    assert len(findings) >= 1, "Expected at least one finding from vuln_app scan"


@pytest.mark.asyncio
async def test_report_renders_without_error(vuln_server: None, tmp_path: pytest.TempdirFactory) -> None:
    """Assert all three report formats render cleanly."""
    db_path = tmp_path / "integration_report.db"
    config = ScanConfig(
        modules=["port", "http"],
        exploit_mode=ExploitMode.NONE,
        rate_limit=20,
    )
    orch = ScanOrchestrator(config=config, db_path=db_path)
    target = Target(host=_TEST_HOST, port=_TEST_PORT)

    session = await orch.run(target)

    from sqlalchemy import select
    with get_session(orch._engine) as db:
        findings = list(
            db.scalars(select(FindingORM).where(FindingORM.session_id == session.id))
        )

    json_report = render(session, findings, ReportFormat.JSON)
    md_report = render(session, findings, ReportFormat.MARKDOWN)
    html_report = render(session, findings, ReportFormat.HTML)

    import json as _json
    parsed = _json.loads(json_report)
    assert "session" in parsed
    assert "findings" in parsed

    assert "# dolphin_pen Report" in md_report
    assert "<html" in html_report.lower()


@pytest.mark.asyncio
async def test_scope_guard_blocks_external(tmp_path: pytest.TempdirFactory) -> None:
    """ScopeGuard must block non-localhost targets even in integration mode."""
    from dolphin_pen.exceptions import OutOfScopeError

    db_path = tmp_path / "scope_test.db"
    orch = ScanOrchestrator(db_path=db_path)

    with pytest.raises(OutOfScopeError):
        await orch.run(Target(host="8.8.8.8", port=80))
