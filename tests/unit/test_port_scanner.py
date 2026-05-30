"""Unit tests for dolphin_pen/modules/port.py."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from dolphin_pen.modules.base import Protocol, RawFinding, Service, Severity, Target
from dolphin_pen.modules.port import PortScanner, tool_available


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_mock_stream(data: bytes = b"HTTP/1.0 200 OK\r\n\r\n") -> tuple[AsyncMock, MagicMock]:
    """Return a (reader, writer) pair that simulates an open TCP connection."""
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=data)

    writer = MagicMock()
    writer.write = MagicMock()
    writer.drain = AsyncMock()
    writer.close = MagicMock()
    writer.wait_closed = AsyncMock()
    return reader, writer


# ---------------------------------------------------------------------------
# discover() — open port
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discover_open_port(mocker: pytest.MonkeyPatch) -> None:
    """discover() returns a Service with Protocol.HTTP when port 80 is open."""
    reader, writer = _make_mock_stream(b"HTTP/1.0 200 OK\r\n\r\n")

    async def fake_open_connection(host: str, port: int) -> tuple[AsyncMock, MagicMock]:
        if port == 80:
            return reader, writer
        raise ConnectionRefusedError

    mocker.patch("dolphin_pen.modules.port.asyncio.open_connection", side_effect=fake_open_connection)

    scanner = PortScanner()
    target = Target(host="127.0.0.1", port=80)
    services = await scanner.discover(target)

    http_services = [s for s in services if s.port == 80]
    assert len(http_services) == 1
    assert http_services[0].protocol == Protocol.HTTP
    assert http_services[0].host == "127.0.0.1"


# ---------------------------------------------------------------------------
# discover() — closed port
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discover_closed_port(mocker: pytest.MonkeyPatch) -> None:
    """discover() returns an empty list when all ports refuse connections."""
    mocker.patch(
        "dolphin_pen.modules.port.asyncio.open_connection",
        side_effect=ConnectionRefusedError,
    )

    scanner = PortScanner()
    target = Target(host="127.0.0.1", port=80)
    services = await scanner.discover(target)

    assert services == []


# ---------------------------------------------------------------------------
# discover() — timeout
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discover_timeout(mocker: pytest.MonkeyPatch) -> None:
    """discover() returns an empty list when connections time out (no crash)."""
    async def slow_connect(*args: object, **kwargs: object) -> None:
        raise asyncio.TimeoutError

    # wait_for wraps open_connection; patch it to raise TimeoutError directly
    mocker.patch(
        "dolphin_pen.modules.port.asyncio.wait_for",
        side_effect=asyncio.TimeoutError,
    )

    scanner = PortScanner()
    target = Target(host="127.0.0.1", port=80)
    services = await scanner.discover(target)

    assert services == []


# ---------------------------------------------------------------------------
# discover() — Redis detection
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discover_redis_pong(mocker: pytest.MonkeyPatch) -> None:
    """discover() sets banner='Redis' and Protocol.TCP when port 6379 replies +PONG."""
    reader, writer = _make_mock_stream(b"+PONG\r\n")

    async def fake_open_connection(host: str, port: int) -> tuple[AsyncMock, MagicMock]:
        if port == 6379:
            return reader, writer
        raise ConnectionRefusedError

    mocker.patch("dolphin_pen.modules.port.asyncio.open_connection", side_effect=fake_open_connection)

    scanner = PortScanner()
    target = Target(host="127.0.0.1", port=6379)
    services = await scanner.discover(target)

    redis_services = [s for s in services if s.port == 6379]
    assert len(redis_services) == 1
    assert redis_services[0].protocol == Protocol.TCP
    assert redis_services[0].banner == "Redis"


# ---------------------------------------------------------------------------
# scan() — no nmap
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_returns_finding(mocker: pytest.MonkeyPatch) -> None:
    """scan() returns at least one RawFinding when nmap is not available."""
    mocker.patch("dolphin_pen.modules.port.tool_available", return_value=False)

    scanner = PortScanner()
    service = Service(host="127.0.0.1", port=80, protocol=Protocol.HTTP)
    findings = await scanner.scan(service)

    assert len(findings) >= 1
    assert isinstance(findings[0], RawFinding)
    assert findings[0].severity == Severity.INFO
    assert "80" in findings[0].title
    assert findings[0].module == "port"


# ---------------------------------------------------------------------------
# scan() — with nmap
# ---------------------------------------------------------------------------

_NMAP_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.57"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


@pytest.mark.asyncio
async def test_scan_with_nmap(mocker: pytest.MonkeyPatch) -> None:
    """scan() populates version info from nmap XML output when nmap is available."""
    mocker.patch("dolphin_pen.modules.port.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.port.run_tool",
        new_callable=AsyncMock,
        return_value=(0, _NMAP_XML, ""),
    )

    scanner = PortScanner()
    service = Service(host="127.0.0.1", port=80, protocol=Protocol.HTTP)
    findings = await scanner.scan(service)

    assert len(findings) >= 1
    finding = findings[0]
    assert isinstance(finding, RawFinding)
    # version detail should be reflected in the evidence or service
    assert "Apache" in finding.evidence.get("version", "") or "Apache" in finding.description


# ---------------------------------------------------------------------------
# scan() — nmap subprocess failure
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_nmap_nonzero_rc(mocker: pytest.MonkeyPatch) -> None:
    """scan() still returns an INFO finding even when nmap exits non-zero."""
    mocker.patch("dolphin_pen.modules.port.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.port.run_tool",
        new_callable=AsyncMock,
        return_value=(1, "", "nmap: permission denied"),
    )

    scanner = PortScanner()
    service = Service(host="127.0.0.1", port=22, protocol=Protocol.TCP)
    findings = await scanner.scan(service)

    assert len(findings) >= 1
    assert findings[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# tool_available() utility
# ---------------------------------------------------------------------------

def test_tool_available_false(mocker: pytest.MonkeyPatch) -> None:
    """tool_available returns False when shutil.which returns None."""
    mocker.patch("shutil.which", return_value=None)
    assert tool_available("nmap") is False


def test_tool_available_true(mocker: pytest.MonkeyPatch) -> None:
    """tool_available returns True when shutil.which finds the binary."""
    mocker.patch("shutil.which", return_value="/usr/bin/nmap")
    assert tool_available("nmap") is True
