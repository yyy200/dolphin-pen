"""Unit tests for dolphin_pen/modules/webapp.py."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from dolphin_pen.modules.base import Protocol, RawFinding, Service, Severity, Target
from dolphin_pen.modules.webapp import WebAppScanner


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def web_service() -> Service:
    """Return a Service object pointing at the local fixture app."""
    return Service(host="127.0.0.1", port=5000, protocol=Protocol.HTTP)


def _make_response(
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Build a minimal httpx.Response for mocking.

    Args:
        status_code: HTTP status code.
        headers: Optional response headers dict.

    Returns:
        An :class:`httpx.Response` instance.
    """
    return httpx.Response(status_code, headers=headers or {})


# ---------------------------------------------------------------------------
# discover()
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discover_http_ok(mocker: Any) -> None:
    """discover() returns a Service when the server replies with any HTTP response."""
    mock_get = AsyncMock(return_value=_make_response(200))
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)

    scanner = WebAppScanner()
    target = Target(host="127.0.0.1", port=5000)
    services = await scanner.discover(target)

    assert len(services) == 1
    assert services[0].host == "127.0.0.1"
    assert services[0].port == 5000
    assert services[0].protocol == Protocol.HTTP


@pytest.mark.asyncio
async def test_discover_connection_refused(mocker: Any) -> None:
    """discover() returns an empty list when the server is not reachable."""
    mock_get = AsyncMock(side_effect=httpx.ConnectError("Connection refused"))
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)

    scanner = WebAppScanner()
    target = Target(host="127.0.0.1", port=5000)
    services = await scanner.discover(target)

    assert services == []


# ---------------------------------------------------------------------------
# _check_clickjacking (via scan())
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_clickjacking_detected(mocker: Any, web_service: Service) -> None:
    """scan() emits a MEDIUM finding when X-Frame-Options and CSP frame-ancestors are absent."""
    resp = _make_response(200, headers={})

    mock_get = AsyncMock(return_value=resp)
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)

    # ZAP is not running — returns INFO finding only
    zap_check = AsyncMock(
        side_effect=httpx.ConnectError("no zap")
    )
    mocker.patch(
        "dolphin_pen.modules.webapp._run_zap_scan",
        new=AsyncMock(
            return_value=[
                RawFinding(
                    module="webapp",
                    title="ZAP not running — active scan skipped. Set DOLPHIN_PEN_ZAP env var.",
                    severity=Severity.INFO,
                    cvss=0.0,
                )
            ]
        ),
    )

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    clickjacking_findings = [
        f for f in findings if "Clickjacking" in f.title or "clickjacking" in f.title.lower()
    ]
    assert len(clickjacking_findings) >= 1
    assert clickjacking_findings[0].severity == Severity.MEDIUM
    assert clickjacking_findings[0].cvss == 6.1


@pytest.mark.asyncio
async def test_clickjacking_not_detected_with_header(mocker: Any, web_service: Service) -> None:
    """scan() emits no clickjacking finding when X-Frame-Options is present."""
    resp = _make_response(200, headers={"X-Frame-Options": "DENY"})

    mock_get = AsyncMock(return_value=resp)
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)
    mocker.patch(
        "dolphin_pen.modules.webapp._run_zap_scan",
        new=AsyncMock(return_value=[]),
    )

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    clickjacking_findings = [f for f in findings if "Clickjacking" in f.title]
    assert len(clickjacking_findings) == 0


# ---------------------------------------------------------------------------
# _check_mime_sniffing (via scan())
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_mime_sniffing_detected(mocker: Any, web_service: Service) -> None:
    """scan() emits a LOW finding when X-Content-Type-Options is absent."""
    resp = _make_response(200, headers={})

    mock_get = AsyncMock(return_value=resp)
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)
    mocker.patch(
        "dolphin_pen.modules.webapp._run_zap_scan",
        new=AsyncMock(return_value=[]),
    )

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    mime_findings = [f for f in findings if "MIME" in f.title]
    assert len(mime_findings) >= 1
    assert mime_findings[0].severity == Severity.LOW
    assert mime_findings[0].cvss == 4.3


# ---------------------------------------------------------------------------
# _check_referrer_policy (via scan())
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_referrer_policy_missing(mocker: Any, web_service: Service) -> None:
    """scan() emits a LOW finding when Referrer-Policy is absent."""
    resp = _make_response(200, headers={})

    mock_get = AsyncMock(return_value=resp)
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", return_value=mock_client)
    mocker.patch(
        "dolphin_pen.modules.webapp._run_zap_scan",
        new=AsyncMock(return_value=[]),
    )

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    rp_findings = [f for f in findings if "Referrer-Policy" in f.title]
    assert len(rp_findings) >= 1
    assert rp_findings[0].severity == Severity.LOW
    assert rp_findings[0].cvss == 3.1


# ---------------------------------------------------------------------------
# _run_zap_scan — ZAP not reachable
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_zap_not_running(mocker: Any, web_service: Service) -> None:
    """scan() returns an INFO finding when the ZAP API is not reachable."""
    # All header checks see a response with all protective headers
    resp = _make_response(
        200,
        headers={
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
    )

    # scan() opens ONE shared AsyncClient for header checks, then
    # _run_zap_scan opens its own client internally.  We need to make the
    # ZAP client raise ConnectError.
    scan_client = AsyncMock()
    scan_client.__aenter__ = AsyncMock(return_value=scan_client)
    scan_client.__aexit__ = AsyncMock(return_value=False)
    scan_client.get = AsyncMock(return_value=resp)

    zap_client = AsyncMock()
    zap_client.__aenter__ = AsyncMock(return_value=zap_client)
    zap_client.__aexit__ = AsyncMock(return_value=False)
    zap_client.get = AsyncMock(side_effect=httpx.ConnectError("no zap"))

    # Return the right client depending on call order: first call = scan
    # client, second call = zap reachability client.
    clients = [scan_client, zap_client]
    call_count = {"n": 0}

    def client_factory(**kwargs: Any) -> Any:
        idx = call_count["n"]
        call_count["n"] += 1
        return clients[min(idx, len(clients) - 1)]

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", side_effect=client_factory)

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    zap_findings = [f for f in findings if "ZAP not running" in f.title]
    assert len(zap_findings) >= 1
    assert zap_findings[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# _run_zap_scan — ZAP reachable, alerts returned
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_zap_alerts_mapped_to_findings(mocker: Any, web_service: Service) -> None:
    """scan() maps ZAP alerts to RawFindings with correct severities."""
    resp = _make_response(
        200,
        headers={
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
    )

    scan_client = AsyncMock()
    scan_client.__aenter__ = AsyncMock(return_value=scan_client)
    scan_client.__aexit__ = AsyncMock(return_value=False)
    scan_client.get = AsyncMock(return_value=resp)

    # ZAP reachability succeeds
    zap_client = AsyncMock()
    zap_client.__aenter__ = AsyncMock(return_value=zap_client)
    zap_client.__aexit__ = AsyncMock(return_value=False)
    zap_client.get = AsyncMock(return_value=_make_response(200))

    clients = [scan_client, zap_client]
    call_count = {"n": 0}

    def client_factory(**kwargs: Any) -> Any:
        idx = call_count["n"]
        call_count["n"] += 1
        return clients[min(idx, len(clients) - 1)]

    mocker.patch("dolphin_pen.modules.webapp.httpx.AsyncClient", side_effect=client_factory)

    # Mock ZAP library
    fake_zap = MagicMock()

    # Spider
    fake_zap.spider.scan.return_value = "1"
    fake_zap.spider.status.return_value = "100"

    # Active scan
    fake_zap.ascan.scan.return_value = "2"
    fake_zap.ascan.status.return_value = "100"

    # Alerts
    fake_zap.core.alerts.return_value = [
        {
            "name": "SQL Injection",
            "risk": "High",
            "description": "SQL injection vulnerability detected.",
            "solution": "Use parameterised queries.",
            "url": "http://127.0.0.1:5000/api/items",
            "param": "id",
            "attack": "' OR 1=1--",
            "evidence": "",
            "pluginId": "40018",
            "cweid": "89",
            "tags": {"OWASP_2021_A": "A03"},
        },
        {
            "name": "Missing Anti-clickjacking Header",
            "risk": "Medium",
            "description": "X-Frame-Options header is missing.",
            "solution": "Add X-Frame-Options header.",
            "url": "http://127.0.0.1:5000/",
            "param": "",
            "attack": "",
            "evidence": "",
            "pluginId": "10020",
            "cweid": "1021",
            "tags": {},
        },
    ]

    mock_zap_module = MagicMock()
    mock_zap_module.ZAPv2.return_value = fake_zap

    mocker.patch.dict("sys.modules", {"zapv2": mock_zap_module})

    scanner = WebAppScanner()
    findings = await scanner.scan(web_service)

    zap_findings = [f for f in findings if f.module == "webapp" and f.cvss > 0]
    # Expect at least the two ZAP alert findings
    assert len(zap_findings) >= 2

    severities = {f.severity for f in zap_findings}
    assert Severity.HIGH in severities
    assert Severity.MEDIUM in severities

    high_findings = [f for f in zap_findings if f.severity == Severity.HIGH]
    assert high_findings[0].cvss == 7.5

    medium_findings = [f for f in zap_findings if f.severity == Severity.MEDIUM]
    assert medium_findings[0].cvss == 5.0
