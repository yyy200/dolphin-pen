"""Unit tests for dolphin_pen/modules/http_api.py."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from dolphin_pen.modules.base import Protocol, RawFinding, Service, Severity, Target
from dolphin_pen.modules.http_api import HttpApiScanner, _looks_like_jwt, tool_available


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def http_service() -> Service:
    """A minimal HTTP service on 127.0.0.1:3000."""
    return Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTP)


@pytest.fixture
def https_service() -> Service:
    """A minimal HTTPS service on 127.0.0.1:3000."""
    return Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTPS)


@pytest.fixture
def scanner() -> HttpApiScanner:
    """A fresh HttpApiScanner instance."""
    return HttpApiScanner()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_response(
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    text: str = "",
    json_data: object = None,
) -> MagicMock:
    """Build a mock httpx.Response-like object."""
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.headers = httpx.Headers(headers or {})
    resp.text = text
    resp.cookies = httpx.Cookies()
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = Exception("no json")
    return resp


def _make_async_client_context(
    get_side_effect=None,
    get_return_value=None,
    post_side_effect=None,
    post_return_value=None,
    options_side_effect=None,
    options_return_value=None,
):
    """Return a MagicMock that works as an async context manager around a fake client.

    Pass a *callable* or *list* as ``*_side_effect`` for dynamic responses.
    Pass a ready-made response mock as ``*_return_value`` for fixed responses.
    """
    client = MagicMock()

    # --- GET ---
    if get_side_effect is not None:
        if callable(get_side_effect) and not isinstance(get_side_effect, MagicMock):
            client.get = AsyncMock(side_effect=get_side_effect)
        elif isinstance(get_side_effect, list):
            client.get = AsyncMock(side_effect=get_side_effect)
        elif isinstance(get_side_effect, Exception) or (
            isinstance(get_side_effect, type) and issubclass(get_side_effect, Exception)
        ):
            client.get = AsyncMock(side_effect=get_side_effect)
        else:
            # Treat as a fixed return value (e.g. a MagicMock response)
            client.get = AsyncMock(return_value=get_side_effect)
    elif get_return_value is not None:
        client.get = AsyncMock(return_value=get_return_value)
    else:
        client.get = AsyncMock(return_value=_mock_response())

    # --- POST ---
    if post_side_effect is not None:
        if callable(post_side_effect) and not isinstance(post_side_effect, MagicMock):
            client.post = AsyncMock(side_effect=post_side_effect)
        elif isinstance(post_side_effect, list):
            client.post = AsyncMock(side_effect=post_side_effect)
        elif isinstance(post_side_effect, Exception) or (
            isinstance(post_side_effect, type) and issubclass(post_side_effect, Exception)
        ):
            client.post = AsyncMock(side_effect=post_side_effect)
        else:
            client.post = AsyncMock(return_value=post_side_effect)
    elif post_return_value is not None:
        client.post = AsyncMock(return_value=post_return_value)
    else:
        client.post = AsyncMock(return_value=_mock_response())

    # --- OPTIONS ---
    if options_side_effect is not None:
        if callable(options_side_effect) and not isinstance(options_side_effect, MagicMock):
            client.options = AsyncMock(side_effect=options_side_effect)
        elif isinstance(options_side_effect, list):
            client.options = AsyncMock(side_effect=options_side_effect)
        elif isinstance(options_side_effect, Exception) or (
            isinstance(options_side_effect, type) and issubclass(options_side_effect, Exception)
        ):
            client.options = AsyncMock(side_effect=options_side_effect)
        else:
            client.options = AsyncMock(return_value=options_side_effect)
    elif options_return_value is not None:
        client.options = AsyncMock(return_value=options_return_value)
    else:
        client.options = AsyncMock(return_value=_mock_response())

    # Make AsyncClient() usable as "async with httpx.AsyncClient(...) as client:"
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=False)
    return ctx, client


# ---------------------------------------------------------------------------
# discover() tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_http_service(mocker) -> None:
    """discover() returns a Service with protocol=HTTP when port responds."""
    ctx, client = _make_async_client_context(
        get_side_effect=[
            _mock_response(200, {"server": "nginx"}),  # http probe
            httpx.ConnectError("refused"),               # https probe
        ]
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    target = Target(host="127.0.0.1", port=3000)
    services = await scanner.discover(target)
    assert len(services) == 1
    assert services[0].protocol == Protocol.HTTP
    assert services[0].host == "127.0.0.1"
    assert services[0].port == 3000


@pytest.mark.asyncio
async def test_discover_https_service(mocker) -> None:
    """discover() returns a Service with protocol=HTTPS for TLS endpoints."""
    ctx, client = _make_async_client_context(
        get_side_effect=[
            httpx.ConnectError("refused"),  # http probe fails
            _mock_response(200),             # https probe succeeds
        ]
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    target = Target(host="127.0.0.1", port=443)
    services = await scanner.discover(target)
    assert len(services) == 1
    assert services[0].protocol == Protocol.HTTPS


@pytest.mark.asyncio
async def test_discover_both_protocols(mocker) -> None:
    """discover() may return two Services if both HTTP and HTTPS respond."""
    ctx, client = _make_async_client_context(
        get_side_effect=[_mock_response(200), _mock_response(200)]
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    target = Target(host="127.0.0.1", port=8080)
    services = await scanner.discover(target)
    assert len(services) == 2


@pytest.mark.asyncio
async def test_discover_connection_refused(mocker) -> None:
    """discover() returns an empty list when the port is closed."""
    ctx, client = _make_async_client_context(
        get_side_effect=httpx.ConnectError("connection refused")
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    target = Target(host="127.0.0.1", port=9999)
    services = await scanner.discover(target)
    assert services == []


@pytest.mark.asyncio
async def test_discover_timeout(mocker) -> None:
    """discover() returns an empty list on timeout instead of crashing."""
    ctx, client = _make_async_client_context(
        get_side_effect=httpx.TimeoutException("timed out")
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    target = Target(host="127.0.0.1", port=9998)
    services = await scanner.discover(target)
    assert services == []


# ---------------------------------------------------------------------------
# _check_openapi tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_openapi_found(mocker) -> None:
    """_check_openapi emits a MEDIUM finding when a spec endpoint returns 200."""
    # First path /openapi.json returns 200; rest raise ConnectError
    def get_side_effect(url, **_kw):
        if url.endswith("/openapi.json"):
            return _mock_response(200)
        raise httpx.ConnectError("not found")

    ctx, client = _make_async_client_context(get_side_effect=get_side_effect)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_openapi("http://127.0.0.1:3000")
    assert any("OpenAPI" in f.title for f in findings)
    assert all(f.severity == Severity.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_check_openapi_not_found(mocker) -> None:
    """_check_openapi returns no findings when all spec paths return 404."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(404)
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_openapi("http://127.0.0.1:3000")
    assert findings == []


@pytest.mark.asyncio
async def test_check_openapi_connection_error(mocker) -> None:
    """_check_openapi returns no findings on connection error (graceful skip)."""
    ctx, client = _make_async_client_context(
        get_side_effect=httpx.ConnectError("refused")
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_openapi("http://127.0.0.1:3000")
    assert findings == []


# ---------------------------------------------------------------------------
# _check_cors tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_cors_wildcard(mocker) -> None:
    """_check_cors emits HIGH when wildcard ACAO is paired with ACAC: true."""
    wildcard_resp = _mock_response(
        200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    ctx, client = _make_async_client_context(options_return_value=wildcard_resp)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_cors("http://127.0.0.1:3000")
    assert any("CORS" in f.title for f in findings)
    cors_findings = [f for f in findings if "CORS" in f.title]
    assert any(f.severity == Severity.HIGH for f in cors_findings)


@pytest.mark.asyncio
async def test_check_cors_origin_reflection(mocker) -> None:
    """_check_cors emits MEDIUM when the server echoes back the request Origin."""
    call_count = 0

    def options_side_effect(url, **kwargs):
        nonlocal call_count
        call_count += 1
        origin = kwargs.get("headers", {}).get("Origin", "")
        if origin == "https://evil.com":
            return _mock_response(
                200,
                headers={"Access-Control-Allow-Origin": "https://evil.com"},
            )
        return _mock_response(200, headers={})

    ctx, client = _make_async_client_context(options_side_effect=options_side_effect)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_cors("http://127.0.0.1:3000")
    assert any("reflection" in f.title.lower() for f in findings)
    assert any(f.severity == Severity.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_check_cors_null_origin(mocker) -> None:
    """_check_cors emits MEDIUM when null origin is reflected back."""
    def options_side_effect(url, **kwargs):
        origin = kwargs.get("headers", {}).get("Origin", "")
        if origin == "null":
            return _mock_response(
                200,
                headers={"Access-Control-Allow-Origin": "null"},
            )
        return _mock_response(200, headers={})

    ctx, client = _make_async_client_context(options_side_effect=options_side_effect)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_cors("http://127.0.0.1:3000")
    assert any("null" in f.title.lower() for f in findings)
    assert any(f.severity == Severity.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_check_cors_clean(mocker) -> None:
    """_check_cors returns no findings for a correctly configured CORS policy."""
    ctx, client = _make_async_client_context(
        options_side_effect=_mock_response(200, headers={})
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_cors("http://127.0.0.1:3000")
    assert findings == []


# ---------------------------------------------------------------------------
# _check_rate_limit tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_rate_limit_no_429(mocker) -> None:
    """_check_rate_limit emits MEDIUM when 20 rapid requests get no 429."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(200)
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    # asyncio.gather is called internally — patch it to return 20 x 200 responses
    mocker.patch(
        "dolphin_pen.modules.http_api.asyncio.gather",
        new=AsyncMock(return_value=[_mock_response(200) for _ in range(20)]),
    )
    scanner = HttpApiScanner()
    findings = await scanner._check_rate_limit("http://127.0.0.1:3000")
    assert any("rate limit" in f.title.lower() for f in findings)
    assert any(f.severity == Severity.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_check_rate_limit_with_429(mocker) -> None:
    """_check_rate_limit returns no findings when 429 is seen."""
    responses = [_mock_response(200) for _ in range(19)] + [_mock_response(429)]
    ctx, client = _make_async_client_context()
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    mocker.patch(
        "dolphin_pen.modules.http_api.asyncio.gather",
        new=AsyncMock(return_value=responses),
    )
    scanner = HttpApiScanner()
    findings = await scanner._check_rate_limit("http://127.0.0.1:3000")
    assert findings == []


# ---------------------------------------------------------------------------
# _check_security_headers tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_security_headers_missing(mocker) -> None:
    """scan() surfaces multiple LOW/MEDIUM findings for missing security headers."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(200, headers={})
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    service = Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTP)
    findings = await scanner._check_security_headers("http://127.0.0.1:3000", service)
    severities = {f.severity for f in findings}
    # Expect at least one MEDIUM (CSP) and LOW findings
    assert Severity.MEDIUM in severities
    assert Severity.LOW in severities
    # Should flag CSP, X-Frame-Options, X-Content-Type-Options at minimum
    assert len(findings) >= 3


@pytest.mark.asyncio
async def test_check_security_headers_https_includes_hsts(mocker) -> None:
    """HSTS finding is included when the service is HTTPS."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(200, headers={})
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    service = Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTPS)
    findings = await scanner._check_security_headers("https://127.0.0.1:3000", service)
    hsts_findings = [f for f in findings if "Strict-Transport-Security" in f.title]
    assert hsts_findings, "HSTS finding expected for HTTPS service"


@pytest.mark.asyncio
async def test_check_security_headers_http_no_hsts(mocker) -> None:
    """HSTS finding is NOT emitted for plain HTTP services."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(200, headers={})
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    service = Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTP)
    findings = await scanner._check_security_headers("http://127.0.0.1:3000", service)
    hsts_findings = [f for f in findings if "Strict-Transport-Security" in f.title]
    assert not hsts_findings, "HSTS finding should not appear for HTTP service"


@pytest.mark.asyncio
async def test_check_security_headers_all_present(mocker) -> None:
    """No findings are emitted when all security headers are present."""
    full_headers_resp = _mock_response(
        200,
        headers={
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000",
        },
    )
    ctx, client = _make_async_client_context(get_return_value=full_headers_resp)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    service = Service(host="127.0.0.1", port=3000, protocol=Protocol.HTTPS)
    findings = await scanner._check_security_headers("https://127.0.0.1:3000", service)
    assert findings == []


# ---------------------------------------------------------------------------
# _check_nuclei tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_nuclei_not_installed(mocker) -> None:
    """_check_nuclei returns an INFO finding when nuclei is not on PATH."""
    mocker.patch("dolphin_pen.modules.http_api.tool_available", return_value=False)
    scanner = HttpApiScanner()
    findings = await scanner._check_nuclei("http://127.0.0.1:3000")
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "nuclei" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_nuclei_installed_parses_output(mocker) -> None:
    """_check_nuclei parses nuclei JSON output into RawFinding objects."""
    nuclei_line = (
        '{"info": {"name": "CVE-2021-1234", "severity": "high", '
        '"description": "Remote code execution", "remediation": "Patch now"}}'
    )
    mocker.patch("dolphin_pen.modules.http_api.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.http_api.run_tool",
        new=AsyncMock(return_value=(0, nuclei_line + "\n", "")),
    )
    scanner = HttpApiScanner()
    findings = await scanner._check_nuclei("http://127.0.0.1:3000")
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "CVE-2021-1234" in findings[0].title


@pytest.mark.asyncio
async def test_nuclei_timeout_handled(mocker) -> None:
    """_check_nuclei handles asyncio.TimeoutError without crashing."""
    import asyncio

    mocker.patch("dolphin_pen.modules.http_api.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.http_api.run_tool",
        new=AsyncMock(side_effect=asyncio.TimeoutError),
    )
    scanner = HttpApiScanner()
    findings = await scanner._check_nuclei("http://127.0.0.1:3000")
    # Should return empty list — timeout is swallowed
    assert findings == []


# ---------------------------------------------------------------------------
# _check_auth_headers tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_auth_headers_unauth_endpoint(mocker) -> None:
    """_check_auth_headers flags HIGH when /api/users returns 200 without auth."""
    unauth_resp = _mock_response(200, text='{"users": []}')
    ctx, client = _make_async_client_context(get_return_value=unauth_resp)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_auth_headers("http://127.0.0.1:3000")
    assert any(f.severity == Severity.HIGH for f in findings)
    assert any("Unauthenticated" in f.title for f in findings)


@pytest.mark.asyncio
async def test_check_auth_headers_401_no_finding(mocker) -> None:
    """_check_auth_headers does not flag endpoints that return 401."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(401)
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_auth_headers("http://127.0.0.1:3000")
    high_findings = [f for f in findings if f.severity == Severity.HIGH]
    assert not high_findings


# ---------------------------------------------------------------------------
# _check_idor tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_idor_detected(mocker) -> None:
    """_check_idor flags HIGH when a different 200 body is returned for alt IDs."""
    def get_side_effect(url, **_kw):
        if url.endswith("/1"):
            return _mock_response(200, text='{"id": 1, "name": "Alice"}')
        if url.endswith("/2"):
            return _mock_response(200, text='{"id": 2, "name": "Bob"}')
        return _mock_response(404)

    ctx, client = _make_async_client_context(get_side_effect=get_side_effect)
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_idor("http://127.0.0.1:3000")
    assert any(f.severity == Severity.HIGH for f in findings)
    assert any("IDOR" in f.title for f in findings)


@pytest.mark.asyncio
async def test_check_idor_baseline_not_found(mocker) -> None:
    """_check_idor returns no findings when the baseline resource is absent."""
    ctx, client = _make_async_client_context(
        get_side_effect=_mock_response(404)
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_idor("http://127.0.0.1:3000")
    assert findings == []


# ---------------------------------------------------------------------------
# _check_mass_assignment tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_mass_assignment_vulnerable(mocker) -> None:
    """_check_mass_assignment emits MEDIUM when privileged fields are reflected."""
    ctx, client = _make_async_client_context()
    client.post = AsyncMock(
        return_value=_mock_response(
            200,
            text='{"id": 1, "role": "admin", "is_admin": true}',
            json_data={"id": 1, "role": "admin", "is_admin": True},
        )
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_mass_assignment("http://127.0.0.1:3000")
    assert any("Mass assignment" in f.title for f in findings)
    assert any(f.severity == Severity.MEDIUM for f in findings)


@pytest.mark.asyncio
async def test_check_mass_assignment_not_reflected(mocker) -> None:
    """_check_mass_assignment emits no findings when fields are stripped."""
    ctx, client = _make_async_client_context()
    client.post = AsyncMock(
        return_value=_mock_response(
            200,
            text='{"id": 1, "name": "item"}',
            json_data={"id": 1, "name": "item"},
        )
    )
    mocker.patch("dolphin_pen.modules.http_api.httpx.AsyncClient", return_value=ctx)
    scanner = HttpApiScanner()
    findings = await scanner._check_mass_assignment("http://127.0.0.1:3000")
    assert findings == []


# ---------------------------------------------------------------------------
# scan() integration (concurrent gather, exception resilience)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scan_collects_all_findings(mocker, http_service) -> None:
    """scan() aggregates findings from all sub-checks."""
    # Patch every individual check to return one finding each
    dummy = _finding_stub()
    mocker.patch.object(HttpApiScanner, "_check_openapi", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_auth_headers", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_cors", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_rate_limit", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_mass_assignment", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_idor", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_security_headers", new=AsyncMock(return_value=[dummy]))
    mocker.patch.object(HttpApiScanner, "_check_nuclei", new=AsyncMock(return_value=[dummy]))

    scanner = HttpApiScanner()
    findings = await scanner.scan(http_service)
    assert len(findings) == 8


@pytest.mark.asyncio
async def test_scan_continues_after_check_exception(mocker, http_service) -> None:
    """scan() does not crash when a sub-check raises an exception."""
    good = _finding_stub()
    mocker.patch.object(HttpApiScanner, "_check_openapi", new=AsyncMock(side_effect=RuntimeError("boom")))
    mocker.patch.object(HttpApiScanner, "_check_auth_headers", new=AsyncMock(return_value=[good]))
    mocker.patch.object(HttpApiScanner, "_check_cors", new=AsyncMock(return_value=[]))
    mocker.patch.object(HttpApiScanner, "_check_rate_limit", new=AsyncMock(return_value=[]))
    mocker.patch.object(HttpApiScanner, "_check_mass_assignment", new=AsyncMock(return_value=[]))
    mocker.patch.object(HttpApiScanner, "_check_idor", new=AsyncMock(return_value=[]))
    mocker.patch.object(HttpApiScanner, "_check_security_headers", new=AsyncMock(return_value=[]))
    mocker.patch.object(HttpApiScanner, "_check_nuclei", new=AsyncMock(return_value=[]))

    scanner = HttpApiScanner()
    findings = await scanner.scan(http_service)
    # _check_openapi errored but the rest of the findings still come through
    assert len(findings) == 1


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------


def _finding_stub() -> RawFinding:
    """Return a minimal RawFinding for use in mock returns."""
    return RawFinding(
        module="http",
        title="stub finding",
        severity=Severity.INFO,
        cvss=0.0,
    )


def test_looks_like_jwt_valid() -> None:
    """_looks_like_jwt returns True for a three-segment dotted string."""
    assert _looks_like_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.") is True


def test_looks_like_jwt_invalid() -> None:
    """_looks_like_jwt returns False for non-JWT strings."""
    assert _looks_like_jwt("Bearer abc123") is False
    assert _looks_like_jwt("") is False
    assert _looks_like_jwt("one.two") is False


def test_tool_available_absent() -> None:
    """tool_available returns False for a guaranteed-missing binary name."""
    assert tool_available("__dolphin_pen_definitely_no_such_binary__") is False
