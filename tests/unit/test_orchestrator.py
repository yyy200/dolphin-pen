"""Unit tests for dolphin_pen.engine.orchestrator."""

from __future__ import annotations

import asyncio

import pytest

from dolphin_pen.engine.orchestrator import (
    ExploitMode,
    RateLimiter,
    ScanConfig,
    ScanOrchestrator,
    ScopeGuard,
)
from dolphin_pen.exceptions import OutOfScopeError
from dolphin_pen.modules.base import Protocol, RawFinding, Service, Severity, Target


# ---------------------------------------------------------------------------
# ScopeGuard
# ---------------------------------------------------------------------------


def test_scope_guard_allows_localhost() -> None:
    """ScopeGuard must not raise for 127.0.0.1."""
    ScopeGuard.validate(Target(host="127.0.0.1", port=3000))  # no error


def test_scope_guard_allows_loopback_range() -> None:
    """ScopeGuard must accept any address in the 127.x.x.x range."""
    ScopeGuard.validate(Target(host="127.0.0.2", port=80))


def test_scope_guard_allows_ipv6_loopback() -> None:
    """ScopeGuard must accept the IPv6 loopback address ::1."""
    ScopeGuard.validate(Target(host="::1", port=80))


def test_scope_guard_allows_localhost_name() -> None:
    """ScopeGuard must accept the 'localhost' hostname."""
    ScopeGuard.validate(Target(host="localhost", port=8080))


def test_scope_guard_blocks_external() -> None:
    """ScopeGuard must raise OutOfScopeError for private but non-loopback IPs."""
    with pytest.raises(OutOfScopeError):
        ScopeGuard.validate(Target(host="192.168.1.1", port=80))


def test_scope_guard_blocks_public_ip() -> None:
    """ScopeGuard must raise OutOfScopeError for public IP addresses."""
    with pytest.raises(OutOfScopeError):
        ScopeGuard.validate(Target(host="8.8.8.8", port=80))


def test_scope_guard_blocks_hostname() -> None:
    """ScopeGuard must raise OutOfScopeError for external hostnames."""
    with pytest.raises(OutOfScopeError):
        ScopeGuard.validate(Target(host="example.com", port=80))


# ---------------------------------------------------------------------------
# RateLimiter
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rate_limiter_allows_fast_requests() -> None:
    """Five requests at rate=100 should complete well under 1 second."""
    rl = RateLimiter(rate=100)
    start = asyncio.get_event_loop().time()
    for _ in range(5):
        await rl.acquire()
    elapsed = asyncio.get_event_loop().time() - start
    assert elapsed < 1.0, f"Expected < 1.0 s but took {elapsed:.3f} s"


@pytest.mark.asyncio
async def test_rate_limiter_single_acquire() -> None:
    """A single acquire should always succeed immediately."""
    rl = RateLimiter(rate=10)
    start = asyncio.get_event_loop().time()
    await rl.acquire()
    elapsed = asyncio.get_event_loop().time() - start
    assert elapsed < 0.5


# ---------------------------------------------------------------------------
# ScanConfig defaults
# ---------------------------------------------------------------------------


def test_scan_config_defaults() -> None:
    """ScanConfig must have the expected default field values."""
    cfg = ScanConfig()
    assert cfg.exploit_mode == ExploitMode.AUTO
    assert cfg.rate_limit == 10
    assert cfg.modules == ["all"]
    assert cfg.out_format == "md"
    assert cfg.timeout == 300


def test_scan_config_custom() -> None:
    """ScanConfig should accept non-default values."""
    cfg = ScanConfig(
        modules=["http", "graphql"],
        exploit_mode=ExploitMode.NONE,
        rate_limit=5,
        out_format="json",
        timeout=60,
    )
    assert cfg.modules == ["http", "graphql"]
    assert cfg.exploit_mode == ExploitMode.NONE
    assert cfg.rate_limit == 5


# ---------------------------------------------------------------------------
# ScanOrchestrator — scope rejection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_orchestrator_rejects_external_target(tmp_path: object) -> None:
    """ScanOrchestrator.run must raise OutOfScopeError for non-localhost targets."""
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    config = ScanConfig(exploit_mode=ExploitMode.NONE)
    orch = ScanOrchestrator(config=config, db_path=tmp_path / "test.db")
    with pytest.raises(OutOfScopeError):
        await orch.run(Target(host="8.8.8.8", port=80))


# ---------------------------------------------------------------------------
# ScanOrchestrator — full run with mocked I/O
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_orchestrator_run_no_network(mocker: object, tmp_path: object) -> None:  # type: ignore[override]
    """Full orchestrator run with all network I/O mocked.

    Verifies:
    * The session is persisted with status='complete'.
    * At least one finding is persisted to the database.
    """
    from pathlib import Path

    from pytest_mock import MockerFixture

    assert isinstance(tmp_path, Path)
    assert isinstance(mocker, MockerFixture)

    http_service = Service(
        host="127.0.0.1",
        port=5000,
        protocol=Protocol.HTTP,
    )
    fake_finding = RawFinding(
        module="http",
        title="Test finding",
        severity=Severity.HIGH,
        cvss=7.5,
        description="A test finding",
        evidence={"key": "value"},
        remediation="Fix it",
    )

    # Mock PortScanner.discover → one HTTP service
    mocker.patch(
        "dolphin_pen.engine.orchestrator.PortScanner.discover",
        return_value=[http_service],
    )
    # Mock PortScanner.scan → empty (no port-level findings)
    mocker.patch(
        "dolphin_pen.engine.orchestrator.PortScanner.scan",
        return_value=[],
    )
    # Mock HttpApiScanner.scan → one finding
    mocker.patch(
        "dolphin_pen.modules.http_api.HttpApiScanner.scan",
        return_value=[fake_finding],
    )
    # Mock all other scanners → empty results
    mocker.patch(
        "dolphin_pen.modules.graphql.GraphQLScanner.scan",
        return_value=[],
    )
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.WsGrpcScanner.scan",
        return_value=[],
    )
    mocker.patch(
        "dolphin_pen.modules.webapp.WebAppScanner.scan",
        return_value=[],
    )
    # Mock all exploit check() → False so we skip execution
    mocker.patch(
        "dolphin_pen.exploits.sqli.SqliExploit.check",
        return_value=False,
    )
    mocker.patch(
        "dolphin_pen.exploits.idor.IdorExploit.check",
        return_value=False,
    )
    mocker.patch(
        "dolphin_pen.exploits.ssrf.SsrfExploit.check",
        return_value=False,
    )
    mocker.patch(
        "dolphin_pen.exploits.auth_bypass.JwtNoneExploit.check",
        return_value=False,
    )
    mocker.patch(
        "dolphin_pen.exploits.auth_bypass.JwtBruteExploit.check",
        return_value=False,
    )
    mocker.patch(
        "dolphin_pen.exploits.auth_bypass.DefaultCredsExploit.check",
        return_value=False,
    )

    config = ScanConfig(exploit_mode=ExploitMode.AUTO)
    orch = ScanOrchestrator(config=config, db_path=tmp_path / "test.db")
    target = Target(host="127.0.0.1", port=5000)

    session = await orch.run(target)

    # Session should be complete
    assert session.status == "complete"
    assert session.finished_at is not None
    assert session.target == "127.0.0.1:5000"

    # At least one finding should be in the DB
    from sqlalchemy import select

    from dolphin_pen.store.db import get_session
    from dolphin_pen.store.models import FindingORM

    with get_session(orch._engine) as db:
        findings = db.scalars(
            select(FindingORM).where(FindingORM.session_id == session.id)
        ).all()

    assert len(findings) >= 1
    assert any(f.title == "Test finding" for f in findings)


@pytest.mark.asyncio
async def test_orchestrator_creates_session_in_db(tmp_path: object) -> None:
    """A session record must be created even when no services are found."""
    from pathlib import Path

    import pytest_mock  # noqa: F401  # ensure pytest-mock is available

    assert isinstance(tmp_path, Path)

    config = ScanConfig(exploit_mode=ExploitMode.NONE)
    orch = ScanOrchestrator(config=config, db_path=tmp_path / "create_test.db")

    # Minimal mocking — just prevent real network calls
    import unittest.mock as mock

    with (
        mock.patch(
            "dolphin_pen.engine.orchestrator.PortScanner.discover",
            return_value=[],
        ),
        mock.patch(
            "dolphin_pen.engine.orchestrator.PortScanner.scan",
            return_value=[],
        ),
    ):
        session = await orch.run(Target(host="127.0.0.1", port=9999))

    assert session.status == "complete"
    assert session.id is not None

    # Verify it's in the DB
    from sqlalchemy import select

    from dolphin_pen.store.db import get_session
    from dolphin_pen.store.models import ScanSessionORM

    with get_session(orch._engine) as db:
        row = db.scalar(
            select(ScanSessionORM).where(ScanSessionORM.id == session.id)
        )

    assert row is not None
    assert row.status == "complete"
