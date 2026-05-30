"""Unit tests for dolphin_pen.store.models and dolphin_pen.store.db.

All tests use an in-memory SQLite database — no filesystem or network
access is required.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from dolphin_pen.store.db import get_engine, get_session, init_db
from dolphin_pen.store.models import ExploitAttemptORM, FindingORM, ScanSessionORM


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_engine():
    """Return a fresh in-memory SQLite engine with all tables created."""
    engine = create_engine("sqlite:///:memory:")
    init_db(engine)
    return engine


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def engine():
    """Provide a fresh in-memory engine for each test."""
    return _make_engine()


@pytest.fixture()
def session(engine):
    """Provide an open Session bound to the in-memory engine."""
    with Session(engine) as s:
        yield s


@pytest.fixture()
def sample_session_id() -> str:
    """Return a deterministic UUID string for use as a session primary key."""
    return str(uuid.uuid4())


@pytest.fixture()
def sample_finding_id() -> str:
    """Return a deterministic UUID string for use as a finding primary key."""
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_create_session(session: Session, sample_session_id: str) -> None:
    """Insert a ScanSessionORM row and query it back; assert all fields match."""
    now = _utcnow()
    sess = ScanSessionORM(
        id=sample_session_id,
        target="127.0.0.1:3000",
        started_at=now,
        finished_at=None,
        status="running",
    )
    session.add(sess)
    session.commit()

    result = session.scalars(
        select(ScanSessionORM).where(ScanSessionORM.id == sample_session_id)
    ).one()

    assert result.id == sample_session_id
    assert result.target == "127.0.0.1:3000"
    assert result.started_at == now
    assert result.finished_at is None
    assert result.status == "running"


def test_create_session_with_finished_at(session: Session) -> None:
    """A completed session stores finished_at and has status 'complete'."""
    start = _utcnow()
    finish = _utcnow()
    sess_id = str(uuid.uuid4())

    sess = ScanSessionORM(
        id=sess_id,
        target="127.0.0.1:8080",
        started_at=start,
        finished_at=finish,
        status="complete",
    )
    session.add(sess)
    session.commit()

    result = session.get(ScanSessionORM, sess_id)
    assert result is not None
    assert result.finished_at == finish
    assert result.status == "complete"


def test_insert_finding(
    session: Session,
    sample_session_id: str,
    sample_finding_id: str,
) -> None:
    """Insert a session and finding; query findings filtered by severity."""
    # Persist parent session first to satisfy the FK constraint.
    parent = ScanSessionORM(
        id=sample_session_id,
        target="127.0.0.1:5000",
        started_at=_utcnow(),
        status="complete",
    )
    session.add(parent)

    finding = FindingORM(
        id=sample_finding_id,
        session_id=sample_session_id,
        module="http_api",
        title="IDOR on /api/users/{id}",
        severity="HIGH",
        cvss=7.5,
        description="Unauthenticated access to other users' data.",
        evidence=json.dumps({"request": "GET /api/users/2", "status": 200}),
        exploited=True,
        safe_to_auto=True,
        remediation="Add authentication middleware to the /api/users route.",
    )
    session.add(finding)
    session.commit()

    # Query by severity
    results = session.scalars(
        select(FindingORM).where(FindingORM.severity == "HIGH")
    ).all()

    assert len(results) >= 1
    matched = next(r for r in results if r.id == sample_finding_id)
    assert matched.module == "http_api"
    assert matched.title == "IDOR on /api/users/{id}"
    assert matched.cvss == pytest.approx(7.5)
    assert matched.exploited is True
    assert matched.safe_to_auto is True

    # Verify the evidence round-trips as JSON
    evidence = json.loads(matched.evidence)
    assert evidence["status"] == 200


def test_insert_finding_multiple_severities(
    session: Session,
    sample_session_id: str,
) -> None:
    """Only findings matching the queried severity are returned."""
    parent = ScanSessionORM(
        id=sample_session_id,
        target="127.0.0.1:5000",
        started_at=_utcnow(),
        status="complete",
    )
    session.add(parent)

    for severity, title in [
        ("CRITICAL", "JWT none-algorithm accepted"),
        ("HIGH", "GraphQL introspection enabled"),
        ("INFO", "X-Frame-Options missing"),
    ]:
        session.add(
            FindingORM(
                id=str(uuid.uuid4()),
                session_id=sample_session_id,
                module="test",
                title=title,
                severity=severity,
                cvss=0.0,
                description="",
                evidence="{}",
                exploited=False,
                safe_to_auto=False,
                remediation="",
            )
        )
    session.commit()

    critical_findings = session.scalars(
        select(FindingORM).where(FindingORM.severity == "CRITICAL")
    ).all()

    assert len(critical_findings) == 1
    assert critical_findings[0].title == "JWT none-algorithm accepted"


def test_exploit_attempt(
    session: Session,
    sample_session_id: str,
    sample_finding_id: str,
) -> None:
    """Insert session + finding + exploit attempt; verify FK relationships."""
    parent = ScanSessionORM(
        id=sample_session_id,
        target="127.0.0.1:5000",
        started_at=_utcnow(),
        status="complete",
    )
    finding = FindingORM(
        id=sample_finding_id,
        session_id=sample_session_id,
        module="webapp",
        title="SQL Injection on /search",
        severity="CRITICAL",
        cvss=9.8,
        description="Classic boolean-blind SQLi.",
        evidence="{}",
        exploited=True,
        safe_to_auto=True,
        remediation="Use parameterised queries.",
    )
    session.add(parent)
    session.add(finding)
    session.commit()

    attempt_id = str(uuid.uuid4())
    attempt = ExploitAttemptORM(
        id=attempt_id,
        finding_id=sample_finding_id,
        exploit_class="dolphin_pen.exploits.sqli.SQLiExploit",
        outcome="success",
        output="Extracted 3 rows from users table.",
        timestamp=_utcnow(),
    )
    session.add(attempt)
    session.commit()

    # Retrieve attempt and verify scalar fields.
    fetched_attempt = session.get(ExploitAttemptORM, attempt_id)
    assert fetched_attempt is not None
    assert fetched_attempt.outcome == "success"
    assert fetched_attempt.exploit_class == "dolphin_pen.exploits.sqli.SQLiExploit"
    assert "3 rows" in fetched_attempt.output

    # Follow the FK: finding_id points to a real finding.
    linked_finding = session.get(FindingORM, fetched_attempt.finding_id)
    assert linked_finding is not None
    assert linked_finding.title == "SQL Injection on /search"
    assert linked_finding.session_id == sample_session_id

    # Follow the FK: session_id points to a real session.
    linked_session = session.get(ScanSessionORM, linked_finding.session_id)
    assert linked_session is not None
    assert linked_session.target == "127.0.0.1:5000"


def test_exploit_attempt_outcomes(
    session: Session,
    sample_session_id: str,
    sample_finding_id: str,
) -> None:
    """All three outcome values can be stored and queried."""
    parent = ScanSessionORM(
        id=sample_session_id,
        target="127.0.0.1:5000",
        started_at=_utcnow(),
        status="complete",
    )
    finding = FindingORM(
        id=sample_finding_id,
        session_id=sample_session_id,
        module="http_api",
        title="Open redirect",
        severity="MEDIUM",
        cvss=5.0,
        description="",
        evidence="{}",
        exploited=False,
        safe_to_auto=True,
        remediation="",
    )
    session.add(parent)
    session.add(finding)
    session.commit()

    for outcome in ("success", "fail", "error"):
        session.add(
            ExploitAttemptORM(
                id=str(uuid.uuid4()),
                finding_id=sample_finding_id,
                exploit_class="TestExploit",
                outcome=outcome,
                output=f"outcome={outcome}",
                timestamp=_utcnow(),
            )
        )
    session.commit()

    attempts = session.scalars(
        select(ExploitAttemptORM).where(
            ExploitAttemptORM.finding_id == sample_finding_id
        )
    ).all()

    outcomes = {a.outcome for a in attempts}
    assert outcomes == {"success", "fail", "error"}


def test_db_path_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """get_engine uses the DOLPHIN_PEN_DB env var when set."""
    db_file = tmp_path / "custom" / "scan.sqlite"
    monkeypatch.setenv("DOLPHIN_PEN_DB", str(db_file))

    engine = get_engine()
    try:
        # The URL should reflect the custom path.
        assert str(db_file) in str(engine.url)
        # Parent directory should have been created.
        assert db_file.parent.exists()
    finally:
        engine.dispose()


def test_db_path_explicit_arg(tmp_path) -> None:
    """get_engine uses the explicit db_path argument over the env var."""
    db_file = tmp_path / "explicit.sqlite"
    engine = get_engine(db_path=db_file)
    try:
        assert str(db_file) in str(engine.url)
    finally:
        engine.dispose()


def test_get_session_context_manager(engine) -> None:
    """get_session yields a usable Session and closes it on exit."""
    init_db(engine)

    session_id = str(uuid.uuid4())
    with get_session(engine) as sess:
        sess.add(
            ScanSessionORM(
                id=session_id,
                target="127.0.0.1:9000",
                started_at=_utcnow(),
                status="running",
            )
        )
        sess.commit()

    # Verify persistence in a new session.
    with get_session(engine) as sess:
        result = sess.get(ScanSessionORM, session_id)
        assert result is not None
        assert result.target == "127.0.0.1:9000"
