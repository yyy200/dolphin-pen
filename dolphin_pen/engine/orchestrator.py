"""Orchestrator, ScopeGuard, RateLimiter, and ScanConfig for dolphin_pen.

This module wires together scanner modules, exploit runners, and DB
persistence into a single :class:`ScanOrchestrator.run` call.

Scope contract
--------------
Only targets within ``127.0.0.0/8`` or ``::1`` are permitted.
:class:`ScopeGuard` is validated before any network I/O is attempted.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

import structlog
from pydantic import BaseModel

from dolphin_pen.exceptions import OutOfScopeError
from dolphin_pen.exploits.auth_bypass import (
    DefaultCredsExploit,
    JwtBruteExploit,
    JwtNoneExploit,
)
from dolphin_pen.exploits.base import Exploit, ExploitResult
from dolphin_pen.exploits.idor import IdorExploit
from dolphin_pen.exploits.sqli import SqliExploit
from dolphin_pen.exploits.ssrf import SsrfExploit
from dolphin_pen.modules.base import RawFinding, Scanner, Service, Target
from dolphin_pen.modules.graphql import GraphQLScanner
from dolphin_pen.modules.http_api import HttpApiScanner
from dolphin_pen.modules.port import PortScanner
from dolphin_pen.modules.webapp import WebAppScanner
from dolphin_pen.modules.ws_grpc import WsGrpcScanner
from dolphin_pen.store.db import get_engine, get_session, init_db
from dolphin_pen.store.models import ExploitAttemptORM, FindingORM, ScanSessionORM

__all__ = [
    "ScopeGuard",
    "RateLimiter",
    "ScanConfig",
    "ExploitMode",
    "ScanOrchestrator",
]

log = structlog.get_logger(__name__)


# ---------------------------------------------------------------------------
# ScopeGuard
# ---------------------------------------------------------------------------


class ScopeGuard:
    """Validates that scan targets are within localhost scope.

    Only IPv4 loopback (``127.0.0.0/8``), the literal hostnames
    ``"localhost"`` and ``"127.0.0.1"``, and the IPv6 loopback ``"::1"``
    are permitted.  Any other target raises :exc:`OutOfScopeError`
    immediately — before any packet is sent.
    """

    ALLOWED_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
    LOOPBACK_PREFIX: str = "127."

    @staticmethod
    def validate(target: Target) -> None:
        """Raise :exc:`OutOfScopeError` if *target* is outside localhost scope.

        Args:
            target: The scan target to validate.

        Raises:
            OutOfScopeError: When ``target.host`` is not within the
                ``127.0.0.0/8`` range or the ``::1`` address.
        """
        host = target.host
        if host in ScopeGuard.ALLOWED_HOSTS:
            return
        if host.startswith(ScopeGuard.LOOPBACK_PREFIX):
            return
        raise OutOfScopeError(
            f"Target '{host}' is outside localhost scope. "
            "dolphin_pen only scans 127.0.0.0/8 and ::1."
        )


# ---------------------------------------------------------------------------
# RateLimiter
# ---------------------------------------------------------------------------


class RateLimiter:
    """Token-bucket rate limiter for outbound requests.

    Tokens are replenished at ``rate`` per second up to a maximum bucket
    size of ``rate``.  Callers :py:meth:`acquire` one token at a time;
    if the bucket is empty, the coroutine sleeps until the next token
    becomes available.

    Args:
        rate: Maximum requests per second (and maximum bucket size).
    """

    def __init__(self, rate: int = 10) -> None:
        """Initialise the token bucket with *rate* tokens/second."""
        self._rate = rate
        self._tokens: float = float(rate)
        self._last_refill: float = asyncio.get_event_loop().time()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a token is available and consume it.

        Refills the bucket based on elapsed wall-clock time before each
        check.  If no token is currently available, sleeps for the
        fractional number of seconds needed to generate the next one.
        """
        async with self._lock:
            now = asyncio.get_event_loop().time()
            elapsed = now - self._last_refill
            self._tokens = min(
                float(self._rate),
                self._tokens + elapsed * self._rate,
            )
            self._last_refill = now

            if self._tokens < 1.0:
                wait_time = (1.0 - self._tokens) / self._rate
                await asyncio.sleep(wait_time)
                self._tokens = 0.0
            else:
                self._tokens -= 1.0


# ---------------------------------------------------------------------------
# ScanConfig / ExploitMode
# ---------------------------------------------------------------------------


class ExploitMode(StrEnum):
    """Controls whether exploits are run during a scan.

    AUTO
        Run all exploits whose ``safe_to_auto`` flag is ``True``
        automatically.  Exploits with ``safe_to_auto = False`` are
        recorded but not executed.
    MANUAL
        Print a prompt for each applicable exploit; execution requires
        operator confirmation (handled by the CLI layer).
    NONE
        Skip all exploit execution; the scan is detection-only.
    """

    AUTO = "auto"
    MANUAL = "manual"
    NONE = "none"


class ScanConfig(BaseModel):
    """Configuration for a single scan invocation.

    Attributes:
        modules: List of module names to activate, or ``["all"]`` for
            every registered scanner.
        exploit_mode: Controls automatic vs. manual vs. no exploit
            execution.
        rate_limit: Maximum outbound requests per second.
        out_format: Report output format (``"json"``, ``"md"``, or
            ``"html"``).
        timeout: Maximum total scan duration in seconds.
    """

    modules: list[str] = ["all"]
    exploit_mode: ExploitMode = ExploitMode.AUTO
    rate_limit: int = 10
    out_format: str = "md"
    timeout: int = 300


# ---------------------------------------------------------------------------
# ScanOrchestrator
# ---------------------------------------------------------------------------


class ScanOrchestrator:
    """Coordinates scanner modules, exploit runners, and DB persistence.

    A single :py:meth:`run` call performs a complete scan:

    1. Validates the target with :class:`ScopeGuard`.
    2. Creates a ``ScanSessionORM`` record in the database.
    3. Runs :class:`~dolphin_pen.modules.port.PortScanner` to discover
       open services.
    4. Fans out the remaining active scanners concurrently.
    5. Persists each :class:`~dolphin_pen.modules.base.RawFinding` as a
       :class:`~dolphin_pen.store.models.FindingORM`.
    6. Runs applicable exploits (respecting ``exploit_mode`` and
       ``safe_to_auto``).
    7. Marks the session as ``"complete"``.

    Args:
        config: Scan configuration; defaults to :class:`ScanConfig`
            with all defaults.
        db_path: Override the SQLite database path (useful in tests).
    """

    ALL_SCANNERS: list[type[Scanner]] = [
        PortScanner,
        HttpApiScanner,
        GraphQLScanner,
        WsGrpcScanner,
        WebAppScanner,
    ]

    ALL_EXPLOITS: list[type[Exploit]] = [
        SqliExploit,
        IdorExploit,
        SsrfExploit,
        JwtNoneExploit,
        JwtBruteExploit,
        DefaultCredsExploit,
    ]

    def __init__(
        self,
        config: ScanConfig | None = None,
        db_path: Path | None = None,
    ) -> None:
        """Initialise the orchestrator and ensure the database is ready.

        Args:
            config: Optional :class:`ScanConfig`; uses defaults if omitted.
            db_path: Optional path to the SQLite file; defers to
                :func:`~dolphin_pen.store.db.get_engine` resolution order when
                ``None``.
        """
        self.config = config or ScanConfig()
        self._engine = get_engine(db_path)
        init_db(self._engine)
        self._rate_limiter = RateLimiter(self.config.rate_limit)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _active_scanners(self) -> list[Scanner]:
        """Return instantiated scanner objects according to ``config.modules``.

        Returns:
            A list of :class:`~dolphin_pen.modules.base.Scanner` instances for
            all configured modules.
        """
        if self.config.modules == ["all"]:
            return [cls() for cls in self.ALL_SCANNERS]

        requested = {m.lower() for m in self.config.modules}
        return [
            cls()
            for cls in self.ALL_SCANNERS
            if cls.name.lower() in requested
        ]

    def _active_exploits(self) -> list[Exploit]:
        """Return instantiated exploit objects for all registered exploits.

        Returns:
            A list of :class:`~dolphin_pen.exploits.base.Exploit` instances.
        """
        return [cls() for cls in self.ALL_EXPLOITS]

    @staticmethod
    def _persist_finding(
        session_id: str,
        finding: RawFinding,
        session: object,
    ) -> FindingORM:
        """Create and add a :class:`FindingORM` to the current DB session.

        Args:
            session_id: UUID string of the parent ``ScanSessionORM``.
            finding: The raw finding to persist.
            session: An open :class:`sqlalchemy.orm.Session`.

        Returns:
            The newly created :class:`FindingORM` (not yet flushed).
        """
        from sqlalchemy.orm import Session as _Session  # local import avoids cycle

        assert isinstance(session, _Session)

        orm = FindingORM(
            id=str(uuid4()),
            session_id=session_id,
            module=finding.module,
            title=finding.title,
            severity=finding.severity.value,
            cvss=finding.cvss,
            description=finding.description,
            evidence=json.dumps(finding.evidence),
            exploited=False,
            safe_to_auto=False,
            remediation=finding.remediation,
        )
        session.add(orm)
        return orm

    @staticmethod
    def _persist_exploit_attempt(
        finding_id: str,
        exploit: Exploit,
        result: ExploitResult,
        session: object,
    ) -> ExploitAttemptORM:
        """Create and add an :class:`ExploitAttemptORM` to the DB session.

        Args:
            finding_id: UUID string of the parent :class:`FindingORM`.
            exploit: The exploit that was executed.
            result: The outcome of ``exploit.execute()``.
            session: An open :class:`sqlalchemy.orm.Session`.

        Returns:
            The newly created :class:`ExploitAttemptORM` (not yet flushed).
        """
        from sqlalchemy.orm import Session as _Session

        assert isinstance(session, _Session)

        outcome: str
        if result.error:
            outcome = "error"
        elif result.success:
            outcome = "success"
        else:
            outcome = "fail"

        orm = ExploitAttemptORM(
            id=str(uuid4()),
            finding_id=finding_id,
            exploit_class=type(exploit).__qualname__,
            outcome=outcome,
            output=result.output,
            timestamp=datetime.now(tz=UTC),
        )
        session.add(orm)
        return orm

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    async def run(self, target: Target) -> ScanSessionORM:
        """Run a full scan against *target* and return the completed session.

        Steps:

        1. :class:`ScopeGuard` validation — raises immediately if out of scope.
        2. Create a ``ScanSessionORM`` record with ``status="running"``.
        3. Determine active scanner set from ``config.modules``.
        4. Run :class:`~dolphin_pen.modules.port.PortScanner`.discover first to
           get the service list.
        5. Fan out all remaining scanners concurrently across discovered
           services via ``asyncio.gather(..., return_exceptions=True)``.
        6. Log module exceptions at WARNING level; never let one crash the
           scan.
        7. Persist all :class:`~dolphin_pen.modules.base.RawFinding` objects to
           the database.
        8. If ``exploit_mode != NONE``, run applicable exploits: safe ones
           automatically, unsafe ones are flagged for manual review.
        9. Mark the session ``status="complete"`` and set ``finished_at``.

        Args:
            target: The host and port to scan.  Must be within
                ``127.0.0.0/8`` or ``::1``.

        Returns:
            The completed :class:`~dolphin_pen.store.models.ScanSessionORM`
            object.

        Raises:
            OutOfScopeError: If the target is outside localhost scope.
        """
        ScopeGuard.validate(target)

        session_id = str(uuid4())
        started_at = datetime.now(tz=UTC)

        log.info(
            "orchestrator.run.start",
            session_id=session_id,
            target=str(target),
            exploit_mode=self.config.exploit_mode.value,
        )

        # ----------------------------------------------------------------
        # 1. Create session record
        # ----------------------------------------------------------------
        with get_session(self._engine) as db:
            scan_session = ScanSessionORM(
                id=session_id,
                target=str(target),
                started_at=started_at,
                finished_at=None,
                status="running",
            )
            db.add(scan_session)
            db.commit()
            db.refresh(scan_session)

        # ----------------------------------------------------------------
        # 2. Determine active scanners
        # ----------------------------------------------------------------
        active_scanners = self._active_scanners()
        scanner_names = [
            s.name
            for s in active_scanners
        ]
        log.debug("orchestrator.scanners", session_id=session_id, scanners=scanner_names)

        # ----------------------------------------------------------------
        # 3. Port scan first to discover services
        # ----------------------------------------------------------------
        port_scanner = PortScanner()
        try:
            services: list[Service] = await port_scanner.discover(target)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "orchestrator.port_discover_failed",
                session_id=session_id,
                error=str(exc),
            )
            services = []

        log.info(
            "orchestrator.discovered",
            session_id=session_id,
            services=len(services),
        )

        # ----------------------------------------------------------------
        # 4. Fan out remaining scanners across all services
        # ----------------------------------------------------------------
        all_findings: list[RawFinding] = []

        non_port_scanners = [s for s in active_scanners if not isinstance(s, PortScanner)]

        if services and non_port_scanners:
            scan_tasks = [
                scanner.scan(svc)
                for scanner in non_port_scanners
                for svc in services
            ]
            raw_results = await asyncio.gather(*scan_tasks, return_exceptions=True)

            for idx, result in enumerate(raw_results):
                if isinstance(result, BaseException):
                    scanner_idx = idx // max(len(services), 1)
                    scanner_name = (
                        non_port_scanners[scanner_idx].name
                        if scanner_idx < len(non_port_scanners)
                        else "unknown"
                    )
                    log.warning(
                        "orchestrator.module_error",
                        session_id=session_id,
                        scanner=scanner_name,
                        error=str(result),
                        error_type=type(result).__name__,
                    )
                else:
                    all_findings.extend(result)

        # Also include port scanner scan() findings for each discovered service
        port_scan_tasks = [port_scanner.scan(svc) for svc in services]
        port_scan_results = await asyncio.gather(*port_scan_tasks, return_exceptions=True)
        for result in port_scan_results:
            if isinstance(result, BaseException):
                log.warning(
                    "orchestrator.port_scan_error",
                    session_id=session_id,
                    error=str(result),
                )
            else:
                all_findings.extend(result)

        log.info(
            "orchestrator.findings_collected",
            session_id=session_id,
            count=len(all_findings),
        )

        # ----------------------------------------------------------------
        # 5. Persist findings to DB
        # ----------------------------------------------------------------
        finding_orm_ids: list[tuple[FindingORM, RawFinding]] = []

        with get_session(self._engine) as db:
            for finding in all_findings:
                orm = self._persist_finding(session_id, finding, db)
                finding_orm_ids.append((orm, finding))
            db.commit()
            # Refresh to get DB-assigned values
            for orm, _ in finding_orm_ids:
                db.refresh(orm)
            persisted_ids = [orm.id for orm, _ in finding_orm_ids]

        log.debug(
            "orchestrator.findings_persisted",
            session_id=session_id,
            count=len(persisted_ids),
        )

        # ----------------------------------------------------------------
        # 6. Exploit phase
        # ----------------------------------------------------------------
        if self.config.exploit_mode != ExploitMode.NONE and services:
            await self._run_exploits(
                session_id=session_id,
                services=services,
                finding_orm_map=finding_orm_ids,
            )

        # ----------------------------------------------------------------
        # 7. Mark session complete
        # ----------------------------------------------------------------
        finished_at = datetime.now(tz=UTC)
        with get_session(self._engine) as db:
            from sqlalchemy import select

            row = db.scalar(
                select(ScanSessionORM).where(ScanSessionORM.id == session_id)
            )
            if row is not None:
                row.status = "complete"
                row.finished_at = finished_at
                db.commit()
                db.refresh(row)
                completed_session = row

        log.info(
            "orchestrator.run.complete",
            session_id=session_id,
            findings=len(all_findings),
            status="complete",
        )

        return completed_session

    # ------------------------------------------------------------------
    # Exploit runner
    # ------------------------------------------------------------------

    async def _run_exploits(
        self,
        session_id: str,
        services: list[Service],
        finding_orm_map: list[tuple[FindingORM, RawFinding]],
    ) -> None:
        """Run applicable exploits against all discovered services.

        For each :class:`~dolphin_pen.exploits.base.Exploit` in
        :attr:`ALL_EXPLOITS`:

        * Calls ``exploit.check(service)``; skips services where ``False``.
        * If ``safe_to_auto = True`` (and ``exploit_mode == AUTO``), runs
          ``exploit.execute(service)`` and persists an
          :class:`~dolphin_pen.store.models.ExploitAttemptORM`.
        * Otherwise, logs "manual confirmation required" and stores the
          attempt record with outcome ``"fail"`` (not run).

        Args:
            session_id: UUID string of the parent scan session.
            services: List of discovered services to probe.
            finding_orm_map: Pairs of persisted :class:`FindingORM` and the
                original :class:`~dolphin_pen.modules.base.RawFinding` (used to
                link exploit attempts to findings).
        """
        exploits = self._active_exploits()

        # Use the first finding ORM as a parent, or create a synthetic one
        # per exploit attempt when no findings are linked.
        default_finding_id: str | None = (
            finding_orm_map[0][0].id if finding_orm_map else None
        )

        for exploit in exploits:
            for service in services:
                try:
                    applicable = await exploit.check(service)
                except Exception as exc:  # noqa: BLE001
                    log.warning(
                        "orchestrator.exploit_check_error",
                        session_id=session_id,
                        exploit=exploit.name,
                        service=f"{service.host}:{service.port}",
                        error=str(exc),
                    )
                    continue

                if not applicable:
                    continue

                exploit_name: str = exploit.name

                if not exploit.safe_to_auto or self.config.exploit_mode != ExploitMode.AUTO:
                    log.info(
                        "orchestrator.exploit_manual",
                        session_id=session_id,
                        exploit=exploit_name,
                        service=f"{service.host}:{service.port}",
                        message="manual confirmation required",
                    )
                    # Persist a placeholder exploit attempt with outcome "fail"
                    if default_finding_id is not None:
                        not_run_result = ExploitResult(
                            success=False,
                            output="Manual confirmation required — not executed automatically.",
                        )
                        with get_session(self._engine) as db:
                            self._persist_exploit_attempt(
                                finding_id=default_finding_id,
                                exploit=exploit,
                                result=not_run_result,
                                session=db,
                            )
                            db.commit()
                    continue

                # --- auto-run safe exploit ---
                log.info(
                    "orchestrator.exploit_run",
                    session_id=session_id,
                    exploit=exploit_name,
                    service=f"{service.host}:{service.port}",
                )

                try:
                    result = await exploit.execute(service)
                except Exception as exc:  # noqa: BLE001
                    log.warning(
                        "orchestrator.exploit_execute_error",
                        session_id=session_id,
                        exploit=exploit_name,
                        service=f"{service.host}:{service.port}",
                        error=str(exc),
                    )
                    result = ExploitResult(
                        success=False,
                        error=str(exc),
                        output="",
                    )

                log.info(
                    "orchestrator.exploit_result",
                    session_id=session_id,
                    exploit=exploit_name,
                    service=f"{service.host}:{service.port}",
                    success=result.success,
                )

                if default_finding_id is not None:
                    with get_session(self._engine) as db:
                        self._persist_exploit_attempt(
                            finding_id=default_finding_id,
                            exploit=exploit,
                            result=result,
                            session=db,
                        )
                        db.commit()
