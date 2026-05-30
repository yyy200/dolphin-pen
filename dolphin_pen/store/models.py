"""SQLAlchemy ORM models for dolphin_pen data persistence.

Three tables are defined here:
  - scan_sessions  — one row per dolphin_pen invocation
  - findings       — one row per discovered vulnerability / info item
  - exploit_attempts — one row per exploit run against a finding
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

__all__ = [
    "Base",
    "ScanSessionORM",
    "FindingORM",
    "ExploitAttemptORM",
]


class Base(DeclarativeBase):
    """Shared declarative base for all dolphin_pen ORM models."""


class ScanSessionORM(Base):
    """Represents a single scan session targeting one host:port.

    Attributes:
        id: UUID4 string, primary key.
        target: The ``host:port`` string that was scanned.
        started_at: UTC timestamp when the session began.
        finished_at: UTC timestamp when the session ended, or None if still running.
        status: One of ``"running"``, ``"complete"``, or ``"error"``.
    """

    __tablename__ = "scan_sessions"

    id: Mapped[str] = mapped_column(primary_key=True)
    target: Mapped[str]
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str]


class FindingORM(Base):
    """Represents a single vulnerability or informational finding.

    Attributes:
        id: UUID4 string, primary key.
        session_id: Foreign key referencing ``scan_sessions.id``.
        module: Name of the scanner module that produced this finding.
        title: Short human-readable title for the finding.
        severity: One of ``CRITICAL``, ``HIGH``, ``MEDIUM``, ``LOW``, ``INFO``.
        cvss: CVSS base score in the range 0.0–10.0.
        description: Full prose description of the finding.
        evidence: JSON-encoded blob of raw evidence (request/response, etc.).
        exploited: Whether an exploit successfully confirmed this finding.
        safe_to_auto: Whether an exploit for this finding is safe to run automatically.
        remediation: Suggested remediation text.
    """

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"))
    module: Mapped[str]
    title: Mapped[str]
    severity: Mapped[str]
    cvss: Mapped[float]
    description: Mapped[str]
    evidence: Mapped[str]
    exploited: Mapped[bool]
    safe_to_auto: Mapped[bool]
    remediation: Mapped[str]


class ExploitAttemptORM(Base):
    """Records a single attempt to exploit a finding.

    Attributes:
        id: UUID4 string, primary key.
        finding_id: Foreign key referencing ``findings.id``.
        exploit_class: Fully-qualified name of the :class:`~dolphin_pen.exploits.base.Exploit`
            subclass that was run.
        outcome: One of ``"success"``, ``"fail"``, or ``"error"``.
        output: Raw text output / stdout captured from the exploit run.
        timestamp: UTC timestamp of the attempt.
    """

    __tablename__ = "exploit_attempts"

    id: Mapped[str] = mapped_column(primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"))
    exploit_class: Mapped[str]
    outcome: Mapped[str]
    output: Mapped[str]
    timestamp: Mapped[datetime]
