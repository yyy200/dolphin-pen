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
import ipaddress
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

import structlog
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from dolphin_pen.engine.ratelimit import RateLimiter, set_active_rate_limiter
from dolphin_pen.exceptions import OutOfScopeError, ScanTimeoutError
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

    Only the IPv4 loopback range (``127.0.0.0/8``), the IPv6 loopback
    (``::1``), and the literal hostname ``"localhost"`` are permitted.  Any
    other target raises :exc:`OutOfScopeError` immediately — before any packet
    is sent.

    The host is parsed with :mod:`ipaddress` rather than matched by string
    prefix, so look-alike hostnames such as ``127.0.0.1.attacker.example`` (or
    any name an attacker can point at a non-loopback address) are rejected.
    """

    ALLOWED_HOSTNAMES: frozenset[str] = frozenset({"localhost"})

    @staticmethod
    def validate(target: Target) -> None:
        """Raise :exc:`OutOfScopeError` if *target* is outside localhost scope.

        Args:
            target: The scan target to validate.

        Raises:
            OutOfScopeError: When ``target.host`` is neither the literal
                ``"localhost"`` nor an IP address within ``127.0.0.0/8`` or
                equal to ``::1``.
        """
        host = target.host
        if host in ScopeGuard.ALLOWED_HOSTNAMES:
            return

        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            # Not an IP literal and not an allowed hostname → out of scope.
            raise OutOfScopeError(
                f"Target '{host}' is outside localhost scope. "
                "dolphin_pen only scans 127.0.0.0/8, ::1, and 'localhost'."
            ) from None

        in_scope = addr in ipaddress.ip_network("127.0.0.0/8") or addr == (
            ipaddress.ip_address("::1")
        )
        if in_scope:
            return

        raise OutOfScopeError(
            f"Target '{host}' is outside localhost scope. "
            "dolphin_pen only scans 127.0.0.0/8, ::1, and 'localhost'."
        )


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


@dataclass
class _ExploitOutcome:
    """Result of probing one service with one exploit (internal use).

    Attributes:
        exploit: The exploit that produced the outcome.
        finding_id: The finding the resulting attempt should be linked to, or
            ``None`` when there is no finding to attach it to.
        result: The :class:`ExploitResult` (a placeholder when *executed* is
            ``False``).
        executed: ``True`` only when ``exploit.execute`` actually ran (i.e. the
            exploit was auto-eligible); ``False`` for manual-confirmation
            placeholders.
    """

    exploit: Exploit
    finding_id: str | None
    result: ExploitResult
    executed: bool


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
        assert isinstance(session, Session)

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
        assert isinstance(session, Session)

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
            ScanTimeoutError: If the scan exceeds ``config.timeout`` seconds.
        """
        ScopeGuard.validate(target)

        session_id = str(uuid4())
        started_at = datetime.now(tz=UTC)

        log.info(
            "orchestrator.run.start",
            session_id=session_id,
            target=str(target),
            exploit_mode=self.config.exploit_mode.value,
            timeout=self.config.timeout,
            rate_limit=self.config.rate_limit,
        )

        # Create the session row up front so a timeout or crash still leaves a
        # record we can mark as failed.
        with get_session(self._engine) as db:
            db.add(
                ScanSessionORM(
                    id=session_id,
                    target=str(target),
                    started_at=started_at,
                    finished_at=None,
                    status="running",
                )
            )
            db.commit()

        # Throttle every outbound request for the duration of this scan.  The
        # limiter lives in a context var, so the scanner/exploit tasks spawned
        # below inherit it automatically.
        set_active_rate_limiter(self._rate_limiter)
        try:
            return await asyncio.wait_for(
                self._run_scan(session_id, target, started_at),
                timeout=self.config.timeout,
            )
        except TimeoutError as exc:
            log.warning(
                "orchestrator.run.timeout",
                session_id=session_id,
                target=str(target),
                timeout=self.config.timeout,
            )
            self._finalize_session(
                session_id, datetime.now(tz=UTC), status="error"
            )
            raise ScanTimeoutError(
                f"Scan of {target} exceeded the {self.config.timeout}s time limit"
            ) from exc
        finally:
            set_active_rate_limiter(None)

    async def _run_scan(
        self,
        session_id: str,
        target: Target,
        started_at: datetime,
    ) -> ScanSessionORM:
        """Run discovery, scanning, persistence, and exploits for one session.

        Split out from :meth:`run` so the whole pipeline can be wrapped in a
        single :func:`asyncio.wait_for` timeout.

        Args:
            session_id: UUID of the already-created session row.
            target: The (already scope-validated) scan target.
            started_at: When the session began (for synthetic finalisation).

        Returns:
            The completed :class:`ScanSessionORM`.
        """
        active_scanners = self._active_scanners()
        log.debug(
            "orchestrator.scanners",
            session_id=session_id,
            scanners=[s.name for s in active_scanners],
        )

        # --- Port scan first to discover services ---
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
            "orchestrator.discovered", session_id=session_id, services=len(services)
        )

        # --- Fan out remaining scanners across all services ---
        all_findings: list[RawFinding] = []
        non_port_scanners = [
            s for s in active_scanners if not isinstance(s, PortScanner)
        ]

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

        # Port scanner scan() findings for each discovered service.
        port_scan_results = await asyncio.gather(
            *[port_scanner.scan(svc) for svc in services],
            return_exceptions=True,
        )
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

        # --- Persist findings ---
        finding_refs: list[tuple[str, RawFinding]] = []
        with get_session(self._engine) as db:
            orms: list[FindingORM] = []
            for finding in all_findings:
                orm = self._persist_finding(session_id, finding, db)
                orms.append(orm)
            db.commit()
            for orm in orms:
                db.refresh(orm)
            # Pair the DB id with the original finding; ids are detach-safe.
            finding_refs = [
                (orm.id, raw) for orm, raw in zip(orms, all_findings, strict=True)
            ]

        log.debug(
            "orchestrator.findings_persisted",
            session_id=session_id,
            count=len(finding_refs),
        )

        # --- Exploit phase ---
        if self.config.exploit_mode != ExploitMode.NONE and services:
            await self._run_exploits(
                session_id=session_id,
                services=services,
                finding_refs=finding_refs,
            )

        # --- Mark session complete ---
        completed = self._finalize_session(
            session_id, datetime.now(tz=UTC), status="complete"
        )
        log.info(
            "orchestrator.run.complete",
            session_id=session_id,
            findings=len(all_findings),
            status="complete",
        )
        return completed

    def _finalize_session(
        self,
        session_id: str,
        finished_at: datetime,
        status: str,
    ) -> ScanSessionORM:
        """Set *status* / *finished_at* on the session row and return it.

        Args:
            session_id: UUID of the session to finalise.
            finished_at: Completion timestamp.
            status: Terminal status (``"complete"`` or ``"error"``).

        Returns:
            The refreshed, detached :class:`ScanSessionORM`.  If the row is
            unexpectedly missing, a synthetic instance carrying the known
            fields is returned so callers always receive a usable object
            (this also avoids the previous ``UnboundLocalError`` failure mode).
        """
        with get_session(self._engine) as db:
            row = db.scalar(
                select(ScanSessionORM).where(ScanSessionORM.id == session_id)
            )
            if row is None:
                log.error("orchestrator.session_missing", session_id=session_id)
                return ScanSessionORM(
                    id=session_id,
                    target="",
                    started_at=finished_at,
                    finished_at=finished_at,
                    status=status,
                )
            row.status = status
            row.finished_at = finished_at
            db.commit()
            db.refresh(row)
            db.expunge(row)
            return row

    # ------------------------------------------------------------------
    # Exploit runner
    # ------------------------------------------------------------------

    async def _run_exploits(
        self,
        session_id: str,
        services: list[Service],
        finding_refs: list[tuple[str, RawFinding]],
    ) -> None:
        """Run applicable exploits against all discovered services concurrently.

        For each ``(exploit, service)`` pair:

        * Calls ``exploit.check(service)``; skips pairs where it returns
          ``False`` or raises.
        * If the exploit is ``safe_to_auto`` and ``exploit_mode == AUTO``, runs
          ``exploit.execute(service)``; on success the linked finding is marked
          ``exploited = True``.
        * Otherwise records a manual-confirmation placeholder attempt.

        The network-bound ``check`` / ``execute`` calls run concurrently (gated
        globally by the active rate limiter); the resulting attempts are then
        persisted in a single sequential DB transaction.  Each attempt links to
        a finding **for the same service** rather than to the first finding of
        the whole session.

        Args:
            session_id: UUID string of the parent scan session.
            services: Discovered services to probe.
            finding_refs: ``(finding_id, RawFinding)`` pairs used to map each
                service to a representative finding.
        """
        exploits = self._active_exploits()

        # Map each service to a representative finding (the port-scan finding
        # carries host/port in its evidence) so attempts link to the right
        # service instead of always to the first finding.
        finding_by_service: dict[tuple[str, int], str] = {}
        for finding_id, raw in finding_refs:
            evidence = raw.evidence or {}
            host = evidence.get("host")
            port = evidence.get("port")
            if host is not None and port is not None:
                finding_by_service.setdefault((str(host), int(port)), finding_id)
        fallback_finding_id: str | None = (
            finding_refs[0][0] if finding_refs else None
        )

        async def _attempt(
            exploit: Exploit, service: Service
        ) -> _ExploitOutcome | None:
            svc_label = f"{service.host}:{service.port}"
            try:
                applicable = await exploit.check(service)
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "orchestrator.exploit_check_error",
                    session_id=session_id,
                    exploit=exploit.name,
                    service=svc_label,
                    error=str(exc),
                )
                return None

            if not applicable:
                return None

            finding_id = finding_by_service.get(
                (service.host, service.port), fallback_finding_id
            )
            auto = (
                exploit.safe_to_auto
                and self.config.exploit_mode == ExploitMode.AUTO
            )

            if not auto:
                log.info(
                    "orchestrator.exploit_manual",
                    session_id=session_id,
                    exploit=exploit.name,
                    service=svc_label,
                    message="manual confirmation required",
                )
                return _ExploitOutcome(
                    exploit=exploit,
                    finding_id=finding_id,
                    result=ExploitResult(
                        success=False,
                        output=(
                            "Manual confirmation required — "
                            "not executed automatically."
                        ),
                    ),
                    executed=False,
                )

            log.info(
                "orchestrator.exploit_run",
                session_id=session_id,
                exploit=exploit.name,
                service=svc_label,
            )
            try:
                result = await exploit.execute(service)
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "orchestrator.exploit_execute_error",
                    session_id=session_id,
                    exploit=exploit.name,
                    service=svc_label,
                    error=str(exc),
                )
                result = ExploitResult(success=False, error=str(exc), output="")

            log.info(
                "orchestrator.exploit_result",
                session_id=session_id,
                exploit=exploit.name,
                service=svc_label,
                success=result.success,
            )
            return _ExploitOutcome(
                exploit=exploit,
                finding_id=finding_id,
                result=result,
                executed=True,
            )

        # Probe concurrently; exceptions are handled inside ``_attempt``.
        outcomes = await asyncio.gather(
            *[_attempt(e, s) for e in exploits for s in services]
        )

        # Persist sequentially — SQLite handles concurrent readers far better
        # than concurrent writers.
        marked_exploited: set[str] = set()
        with get_session(self._engine) as db:
            for outcome in outcomes:
                if outcome is None or outcome.finding_id is None:
                    continue
                self._persist_exploit_attempt(
                    finding_id=outcome.finding_id,
                    exploit=outcome.exploit,
                    result=outcome.result,
                    session=db,
                )
                if (
                    outcome.executed
                    and outcome.result.success
                    and outcome.finding_id not in marked_exploited
                ):
                    finding_row = db.scalar(
                        select(FindingORM).where(
                            FindingORM.id == outcome.finding_id
                        )
                    )
                    if finding_row is not None:
                        finding_row.exploited = True
                    marked_exploited.add(outcome.finding_id)
            db.commit()
