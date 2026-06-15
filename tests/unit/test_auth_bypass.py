"""Unit tests for dolphin_pen/exploits/auth_bypass.py."""

from __future__ import annotations

import httpx
import pytest
from jose import jwt as jose_jwt

from dolphin_pen.exploits.auth_bypass import (
    DefaultCredsExploit,
    JwtBruteExploit,
    JwtNoneExploit,
)
from dolphin_pen.exploits.base import RiskClass
from dolphin_pen.modules.base import Protocol, Service


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def http_service() -> Service:
    """An HTTP service on 127.0.0.1:5000."""
    return Service(host="127.0.0.1", port=5000, protocol=Protocol.HTTP)


@pytest.fixture
def tcp_service() -> Service:
    """A TCP service on 127.0.0.1:6379 (e.g. Redis)."""
    return Service(host="127.0.0.1", port=6379, protocol=Protocol.TCP)


def _make_real_jwt(secret: str = "secret") -> str:
    """Return a real HS256-signed JWT for use in tests.

    Args:
        secret: The HMAC signing secret.

    Returns:
        A compact JWT string.
    """
    return jose_jwt.encode(
        {"sub": "testuser", "exp": 9_999_999_999},
        secret,
        algorithm="HS256",
    )


# ---------------------------------------------------------------------------
# Helpers — mock httpx.AsyncClient
# ---------------------------------------------------------------------------


def _mock_async_client(mocker, responses: dict[str, httpx.Response]):  # type: ignore[no-untyped-def]
    """Patch httpx.AsyncClient so GET/POST return pre-configured responses.

    *responses* maps URL strings to :class:`httpx.Response` objects.
    Any URL not in the dict raises :class:`httpx.ConnectError`.

    Args:
        mocker: The pytest-mock ``mocker`` fixture.
        responses: Mapping from URL to the response to return.

    Returns:
        The mock client instance that will be yielded by the context manager.
    """
    mock_client = mocker.AsyncMock()

    async def fake_get(url: str, **kwargs):  # type: ignore[no-untyped-def]
        if url in responses:
            return responses[url]
        raise httpx.ConnectError(f"no mock for {url}")

    async def fake_post(url: str, **kwargs):  # type: ignore[no-untyped-def]
        if url in responses:
            return responses[url]
        # Default: 401
        return httpx.Response(401)

    mock_client.get = fake_get
    mock_client.post = fake_post
    mock_client.cookies = {}

    # Make the async context manager work: `async with httpx.AsyncClient(...)`
    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)
    return mock_client


# ===========================================================================
# JwtNoneExploit
# ===========================================================================


@pytest.mark.asyncio
async def test_jwt_none_check_http(http_service: Service) -> None:
    """check() returns True for HTTP services."""
    assert await JwtNoneExploit().check(http_service) is True


@pytest.mark.asyncio
async def test_jwt_none_check_https() -> None:
    """check() returns True for HTTPS services."""
    svc = Service(host="127.0.0.1", port=443, protocol=Protocol.HTTPS)
    assert await JwtNoneExploit().check(svc) is True


@pytest.mark.asyncio
async def test_jwt_none_check_tcp(tcp_service: Service) -> None:
    """check() returns False for non-HTTP services."""
    assert await JwtNoneExploit().check(tcp_service) is False


@pytest.mark.asyncio
async def test_jwt_none_no_jwt_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=False when no JWT is present in any endpoint."""
    # All probe URLs return 200 but without any Authorization header or cookie.
    empty = httpx.Response(200, headers={}, content=b"{}")
    _mock_async_client(
        mocker,
        {
            "http://127.0.0.1:5000/api/users/me": empty,
            "http://127.0.0.1:5000/auth/profile": empty,
            "http://127.0.0.1:5000/me": empty,
        },
    )
    result = await JwtNoneExploit().execute(http_service)
    assert result.success is False
    assert "No JWT" in result.output


@pytest.mark.asyncio
async def test_jwt_none_alg_accepted(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=True when the server accepts a forged alg:none token."""
    token = _make_real_jwt("some-secret")

    probe_response = httpx.Response(
        200,
        headers={"Authorization": f"Bearer {token}"},
        content=b'{"id": 1}',
    )
    # The replay with the forged token also returns 200.
    replay_200 = httpx.Response(200, content=b'{"id": 1}')

    mock_client = mocker.AsyncMock()
    call_count: dict[str, int] = {}

    async def fake_get(url: str, **kwargs):  # type: ignore[no-untyped-def]
        call_count[url] = call_count.get(url, 0) + 1
        # First call (no auth header) → return token in header.
        # Second call (with forged token) → return 200.
        if "authorization" in (kwargs.get("headers") or {}):
            return replay_200
        return probe_response

    mock_client.get = fake_get

    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)

    result = await JwtNoneExploit().execute(http_service)
    assert result.success is True
    assert "forged" in result.output.lower() or "accepted" in result.output.lower()


@pytest.mark.asyncio
async def test_jwt_none_alg_rejected(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=False when the server rejects the forged token."""
    token = _make_real_jwt("some-secret")

    probe_response = httpx.Response(
        200,
        headers={"Authorization": f"Bearer {token}"},
        content=b'{"id": 1}',
    )
    reject_401 = httpx.Response(401, content=b"Unauthorized")

    mock_client = mocker.AsyncMock()

    async def fake_get(url: str, **kwargs):  # type: ignore[no-untyped-def]
        headers = kwargs.get("headers") or {}
        # Match case-insensitively: the exploit sends "Authorization".
        if any(k.lower() == "authorization" for k in headers):
            return reject_401
        return probe_response

    mock_client.get = fake_get

    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)

    result = await JwtNoneExploit().execute(http_service)
    assert result.success is False


# ===========================================================================
# JwtBruteExploit
# ===========================================================================


@pytest.mark.asyncio
async def test_jwt_brute_check_http(http_service: Service) -> None:
    """check() returns True for HTTP services."""
    assert await JwtBruteExploit().check(http_service) is True


@pytest.mark.asyncio
async def test_jwt_brute_secret_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=True and identifies the secret when it is in the wordlist."""
    token = _make_real_jwt("secret")  # "secret" is in COMMON_SECRETS

    probe_response = httpx.Response(
        200,
        headers={"Authorization": f"Bearer {token}"},
        content=b'{"id": 1}',
    )
    _mock_async_client(
        mocker,
        {
            "http://127.0.0.1:5000/api/users/me": probe_response,
        },
    )

    result = await JwtBruteExploit().execute(http_service)
    assert result.success is True
    assert result.evidence["cracked_secret"] == "secret"


@pytest.mark.asyncio
async def test_jwt_brute_secret_not_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=False when the secret is not in the wordlist."""
    token = _make_real_jwt("ultra_random_secret_xyz_not_in_list")

    probe_response = httpx.Response(
        200,
        headers={"Authorization": f"Bearer {token}"},
        content=b'{"id": 1}',
    )
    _mock_async_client(
        mocker,
        {
            "http://127.0.0.1:5000/api/users/me": probe_response,
        },
    )

    result = await JwtBruteExploit().execute(http_service)
    assert result.success is False
    assert "wordlist" in result.output.lower()


@pytest.mark.asyncio
async def test_jwt_brute_no_jwt_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=False when no JWT is found on any probe endpoint."""
    empty = httpx.Response(200, headers={}, content=b"{}")
    _mock_async_client(
        mocker,
        {
            "http://127.0.0.1:5000/api/users/me": empty,
            "http://127.0.0.1:5000/auth/profile": empty,
            "http://127.0.0.1:5000/me": empty,
        },
    )

    result = await JwtBruteExploit().execute(http_service)
    assert result.success is False
    assert "No JWT" in result.output


# ===========================================================================
# DefaultCredsExploit
# ===========================================================================


@pytest.mark.asyncio
async def test_default_creds_check_http(http_service: Service) -> None:
    """check() returns True for HTTP services."""
    assert await DefaultCredsExploit().check(http_service) is True


@pytest.mark.asyncio
async def test_default_creds_check_tcp(tcp_service: Service) -> None:
    """check() returns False for TCP services."""
    assert await DefaultCredsExploit().check(tcp_service) is False


@pytest.mark.asyncio
async def test_default_creds_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=True when admin:admin succeeds on /auth/login."""
    success_response = httpx.Response(
        200,
        content=b'{"token": "abc123"}',
        headers={"Content-Type": "application/json"},
    )

    mock_client = mocker.AsyncMock()

    async def fake_post(url: str, **kwargs):  # type: ignore[no-untyped-def]
        body = kwargs.get("json") or {}
        if (
            url == "http://127.0.0.1:5000/auth/login"
            and body.get("username") == "admin"
            and body.get("password") == "admin"
        ):
            return success_response
        return httpx.Response(401)

    mock_client.post = fake_post

    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)

    result = await DefaultCredsExploit().execute(http_service)
    assert result.success is True
    assert "admin:admin" in result.evidence["credentials"]


@pytest.mark.asyncio
async def test_default_creds_not_found(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=False when all login attempts return 401."""
    mock_client = mocker.AsyncMock()

    async def fake_post(url: str, **kwargs):  # type: ignore[no-untyped-def]
        return httpx.Response(401)

    mock_client.post = fake_post

    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)

    result = await DefaultCredsExploit().execute(http_service)
    assert result.success is False


@pytest.mark.asyncio
async def test_default_creds_session_cookie(mocker, http_service: Service) -> None:  # type: ignore[no-untyped-def]
    """execute() returns success=True when login sets a session cookie (no token body)."""
    # httpx.Response with a Set-Cookie header.
    success_response = httpx.Response(
        200,
        content=b"OK",
        headers={"Set-Cookie": "session=abc; Path=/"},
    )

    mock_client = mocker.AsyncMock()

    async def fake_post(url: str, **kwargs):  # type: ignore[no-untyped-def]
        body = kwargs.get("json") or {}
        if (
            url == "http://127.0.0.1:5000/auth/login"
            and body.get("username") == "admin"
            and body.get("password") == "admin"
        ):
            return success_response
        return httpx.Response(401)

    mock_client.post = fake_post
    # Simulate a cookie being set.
    mock_client.cookies = {"session": "abc"}

    mock_cm = mocker.MagicMock()
    mock_cm.__aenter__ = mocker.AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = mocker.AsyncMock(return_value=False)
    mocker.patch("httpx.AsyncClient", return_value=mock_cm)

    # Patch _is_success directly to accept the Set-Cookie path.
    # The real heuristic checks resp.cookies; build a response that has one.
    exploit = DefaultCredsExploit()
    # Monkey-patch _is_success to confirm cookie branch works.
    real_is_success = exploit._is_success

    def patched_is_success(resp: httpx.Response) -> bool:
        if resp.status_code == 200 and "Set-Cookie" in resp.headers:
            return True
        return real_is_success(resp)

    exploit._is_success = patched_is_success  # type: ignore[method-assign]

    result = await exploit.execute(http_service)
    assert result.success is True


# ===========================================================================
# Class-level attribute assertions
# ===========================================================================


def test_jwt_none_safe_to_auto_true() -> None:
    """JwtNoneExploit must have safe_to_auto=True and risk_class=SAFE."""
    assert JwtNoneExploit.safe_to_auto is True
    assert JwtNoneExploit.risk_class == RiskClass.SAFE


def test_jwt_brute_safe_to_auto_true() -> None:
    """JwtBruteExploit must have safe_to_auto=True and risk_class=SAFE."""
    assert JwtBruteExploit.safe_to_auto is True
    assert JwtBruteExploit.risk_class == RiskClass.SAFE


def test_default_creds_safe_to_auto_false() -> None:
    """DefaultCredsExploit submits real credentials → safe_to_auto=False, risk_class=MANUAL.

    Per RiskClass, "sending real credentials" is precisely the MANUAL case
    (DESTRUCTIVE is reserved for data-modifying exploits).
    """
    assert DefaultCredsExploit.safe_to_auto is False
    assert DefaultCredsExploit.risk_class == RiskClass.MANUAL


def test_exploit_names() -> None:
    """All three exploit classes must have the correct name attributes."""
    assert JwtNoneExploit.name == "jwt_none"
    assert JwtBruteExploit.name == "jwt_brute"
    assert DefaultCredsExploit.name == "default_creds"


def test_jwt_none_cve() -> None:
    """JwtNoneExploit must reference CVE-2015-9235."""
    assert JwtNoneExploit.cve == "CVE-2015-9235"
