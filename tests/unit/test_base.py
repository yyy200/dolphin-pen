"""Unit tests for dolphin_pen/modules/base.py and dolphin_pen/exploits/base.py."""

from __future__ import annotations

import asyncio

import pytest
from pydantic import ValidationError

from dolphin_pen.exploits.base import Exploit, ExploitResult, RiskClass
from dolphin_pen.modules.base import Protocol, RawFinding, Scanner, Service, Severity, Target


# ---------------------------------------------------------------------------
# Target
# ---------------------------------------------------------------------------


def test_target_str() -> None:
    """str(Target) should include both the host and port."""
    target = Target(host="127.0.0.1", port=3000)
    result = str(target)
    assert "127.0.0.1" in result
    assert "3000" in result


# ---------------------------------------------------------------------------
# RawFinding — CVSS bounds
# ---------------------------------------------------------------------------


def test_raw_finding_cvss_too_high() -> None:
    """cvss > 10.0 must raise ValidationError."""
    with pytest.raises(ValidationError):
        RawFinding(
            module="test",
            title="overflow",
            severity=Severity.CRITICAL,
            cvss=10.1,
        )


def test_raw_finding_cvss_lower_bound() -> None:
    """cvss=0.0 is a valid INFO-level finding."""
    finding = RawFinding(
        module="test",
        title="info finding",
        severity=Severity.INFO,
        cvss=0.0,
    )
    assert finding.cvss == 0.0


def test_raw_finding_cvss_upper_bound() -> None:
    """cvss=10.0 is the maximum valid value."""
    finding = RawFinding(
        module="test",
        title="critical finding",
        severity=Severity.CRITICAL,
        cvss=10.0,
    )
    assert finding.cvss == 10.0


# ---------------------------------------------------------------------------
# Scanner stub
# ---------------------------------------------------------------------------


class _ConcreteScanner(Scanner):
    """Minimal Scanner implementation for testing."""

    name = "stub"
    description = "A stub scanner that always returns empty lists."

    async def discover(self, target: Target) -> list[Service]:
        """Return an empty service list."""
        return []

    async def scan(self, service: Service) -> list[RawFinding]:
        """Return an empty findings list."""
        return []


@pytest.mark.asyncio
async def test_scanner_stub_discover() -> None:
    """A concrete Scanner subclass must be instantiable and callable."""
    scanner = _ConcreteScanner()
    target = Target(host="127.0.0.1", port=8080)
    result = await scanner.discover(target)
    assert result == []


@pytest.mark.asyncio
async def test_scanner_stub_scan() -> None:
    """Scanner.scan returns an empty list for the stub implementation."""
    scanner = _ConcreteScanner()
    service = Service(host="127.0.0.1", port=8080, protocol=Protocol.HTTP)
    result = await scanner.scan(service)
    assert result == []


def test_scanner_stub_via_asyncio_run() -> None:
    """Scanner methods are reachable via asyncio.run."""
    scanner = _ConcreteScanner()
    target = Target(host="127.0.0.1", port=9000)
    service = Service(host="127.0.0.1", port=9000, protocol=Protocol.TCP)
    assert asyncio.run(scanner.discover(target)) == []
    assert asyncio.run(scanner.scan(service)) == []


# ---------------------------------------------------------------------------
# Exploit stub
# ---------------------------------------------------------------------------


class _ConcreteExploit(Exploit):
    """Minimal Exploit implementation for testing."""

    name = "stub-exploit"
    cve = None
    safe_to_auto = True
    risk_class = RiskClass.SAFE

    async def check(self, service: Service) -> bool:
        """Always report the service as vulnerable."""
        return True

    async def execute(self, service: Service) -> ExploitResult:
        """Return a successful result with no side-effects."""
        return ExploitResult(success=True)


def test_exploit_stub_attributes() -> None:
    """Concrete Exploit subclass must expose the required class attributes."""
    exploit = _ConcreteExploit()
    assert exploit.safe_to_auto is True
    assert exploit.risk_class is RiskClass.SAFE
    assert exploit.cve is None
    assert exploit.name == "stub-exploit"


@pytest.mark.asyncio
async def test_exploit_stub_check() -> None:
    """Exploit.check returns True for the stub implementation."""
    exploit = _ConcreteExploit()
    service = Service(host="127.0.0.1", port=8080, protocol=Protocol.HTTP)
    assert await exploit.check(service) is True


@pytest.mark.asyncio
async def test_exploit_stub_execute() -> None:
    """Exploit.execute returns ExploitResult(success=True) for the stub."""
    exploit = _ConcreteExploit()
    service = Service(host="127.0.0.1", port=8080, protocol=Protocol.HTTP)
    result = await exploit.execute(service)
    assert isinstance(result, ExploitResult)
    assert result.success is True
    assert result.error is None


# ---------------------------------------------------------------------------
# Severity ordering
# ---------------------------------------------------------------------------


def test_severity_ordering() -> None:
    """CRITICAL and LOW must be distinct enum members."""
    assert Severity.CRITICAL != Severity.LOW


def test_severity_values() -> None:
    """All five severity levels exist and have the expected string values."""
    assert Severity.CRITICAL.value == "CRITICAL"
    assert Severity.HIGH.value == "HIGH"
    assert Severity.MEDIUM.value == "MEDIUM"
    assert Severity.LOW.value == "LOW"
    assert Severity.INFO.value == "INFO"


# ---------------------------------------------------------------------------
# RiskClass values
# ---------------------------------------------------------------------------


def test_risk_class_values() -> None:
    """SAFE, DESTRUCTIVE, and MANUAL must be distinct enum members."""
    assert RiskClass.SAFE != RiskClass.DESTRUCTIVE
    assert RiskClass.SAFE != RiskClass.MANUAL
    assert RiskClass.DESTRUCTIVE != RiskClass.MANUAL


def test_risk_class_string_values() -> None:
    """RiskClass enum members must have the expected string values."""
    assert RiskClass.SAFE.value == "SAFE"
    assert RiskClass.DESTRUCTIVE.value == "DESTRUCTIVE"
    assert RiskClass.MANUAL.value == "MANUAL"
