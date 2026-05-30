"""Unit tests for dolphin_pen/modules/ws_grpc.py."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dolphin_pen.modules.base import Protocol, Service, Severity, Target
from dolphin_pen.modules.ws_grpc import WsGrpcScanner


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def scanner() -> WsGrpcScanner:
    """Return a fresh WsGrpcScanner instance."""
    return WsGrpcScanner()


@pytest.fixture
def ws_service() -> Service:
    """Return a WebSocket service fixture."""
    return Service(host="127.0.0.1", port=8080, protocol=Protocol.WEBSOCKET, banner="/ws")


@pytest.fixture
def grpc_service() -> Service:
    """Return a gRPC service fixture."""
    return Service(host="127.0.0.1", port=50051, protocol=Protocol.GRPC)


@pytest.fixture
def target() -> Target:
    """Return a Target pointing at localhost:8080."""
    return Target(host="127.0.0.1", port=8080)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_ws_cm() -> MagicMock:
    """Return a mock that behaves as an async context manager for websockets.connect."""
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=MagicMock())
    cm.__aexit__ = AsyncMock(return_value=False)
    return cm


# ---------------------------------------------------------------------------
# discover — WebSocket
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_websocket(scanner: WsGrpcScanner, target: Target, mocker: MagicMock) -> None:
    """discover() returns a WebSocket Service when websockets.connect succeeds."""
    cm = _make_ws_cm()
    mocker.patch("dolphin_pen.modules.ws_grpc.asyncio.timeout", return_value=MagicMock(
        __aenter__=AsyncMock(return_value=None),
        __aexit__=AsyncMock(return_value=False),
    ))
    mocker.patch("websockets.connect", return_value=cm)
    # Ensure gRPC probe fails quickly so it doesn't slow the test
    mocker.patch.object(scanner, "_probe_grpc", AsyncMock(return_value=None))

    services = await scanner.discover(target)

    assert len(services) == 1
    assert services[0].protocol == Protocol.WEBSOCKET
    assert services[0].host == "127.0.0.1"
    assert services[0].port == 8080


@pytest.mark.asyncio
async def test_discover_ws_connection_refused(
    scanner: WsGrpcScanner, target: Target, mocker: MagicMock
) -> None:
    """discover() returns an empty list when WebSocket connect raises OSError."""
    mocker.patch("websockets.connect", side_effect=OSError("connection refused"))
    mocker.patch.object(scanner, "_probe_grpc", AsyncMock(return_value=None))

    services = await scanner.discover(target)

    assert services == []


@pytest.mark.asyncio
async def test_discover_grpc(scanner: WsGrpcScanner, mocker: MagicMock) -> None:
    """discover() returns a gRPC Service when grpc channel_ready succeeds."""
    mocker.patch.object(scanner, "_probe_websocket", AsyncMock(return_value=None))

    mock_channel = AsyncMock()
    mock_channel.channel_ready = AsyncMock(return_value=None)
    mock_channel.close = AsyncMock(return_value=None)

    mock_grpc_aio = MagicMock()
    mock_grpc_aio.insecure_channel.return_value = mock_channel

    mocker.patch("grpc.aio", mock_grpc_aio, create=True)

    target = Target(host="127.0.0.1", port=50051)
    # Use _probe_grpc directly with the mock in place
    mock_service = Service(host="127.0.0.1", port=50051, protocol=Protocol.GRPC)
    mocker.patch.object(scanner, "_probe_grpc", AsyncMock(return_value=mock_service))

    services = await scanner.discover(target)

    assert len(services) == 1
    assert services[0].protocol == Protocol.GRPC


# ---------------------------------------------------------------------------
# scan — WebSocket checks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ws_no_origin_finding(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """scan() produces a MEDIUM finding when no-origin connection succeeds."""
    cm = _make_ws_cm()
    mocker.patch("websockets.connect", return_value=cm)
    mocker.patch("dolphin_pen.modules.ws_grpc.asyncio.timeout", return_value=MagicMock(
        __aenter__=AsyncMock(return_value=None),
        __aexit__=AsyncMock(return_value=False),
    ))

    # Only run _check_ws_no_origin to isolate the test
    findings = await scanner._check_ws_no_origin(ws_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "Origin" in findings[0].title
    assert findings[0].cvss == 5.4


@pytest.mark.asyncio
async def test_ws_no_origin_rejected(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """_check_ws_no_origin returns empty list when the connection is refused."""
    mocker.patch("websockets.connect", side_effect=OSError("rejected"))

    findings = await scanner._check_ws_no_origin(ws_service)

    assert findings == []


@pytest.mark.asyncio
async def test_ws_evil_origin_accepted(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """_check_ws_origin_bypass returns a HIGH finding when evil origin is accepted."""
    cm = _make_ws_cm()
    mocker.patch("websockets.connect", return_value=cm)
    mocker.patch("dolphin_pen.modules.ws_grpc.asyncio.timeout", return_value=MagicMock(
        __aenter__=AsyncMock(return_value=None),
        __aexit__=AsyncMock(return_value=False),
    ))

    findings = await scanner._check_ws_origin_bypass(ws_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "Origin" in findings[0].title
    assert findings[0].cvss == 7.4
    assert "evil.com" in findings[0].evidence.get("origin_sent", "")


@pytest.mark.asyncio
async def test_ws_evil_origin_rejected(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """_check_ws_origin_bypass returns empty list when evil origin is rejected."""
    mocker.patch("websockets.connect", side_effect=Exception("403 Forbidden"))

    findings = await scanner._check_ws_origin_bypass(ws_service)

    assert findings == []


@pytest.mark.asyncio
async def test_ws_message_injection_echo(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """_check_ws_message_injection finds injection when the server echoes payloads."""
    json_payload = json.dumps({"admin": True, "role": "admin"})

    mock_ws = AsyncMock()
    mock_ws.send = AsyncMock(return_value=None)
    # First recv echoes the JSON payload, second echoes the XSS payload
    mock_ws.recv = AsyncMock(
        side_effect=[json_payload, "<script>alert(1)</script>"]
    )
    mock_ws.close = AsyncMock(return_value=None)

    # websockets.connect is awaited directly (not used as context manager) in
    # _check_ws_message_injection, so we make it an awaitable returning mock_ws.
    connect_coro = AsyncMock(return_value=mock_ws)
    mocker.patch("websockets.connect", connect_coro)

    findings = await scanner._check_ws_message_injection(ws_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].cvss == 6.1
    assert "injection" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_ws_message_injection_no_echo(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """_check_ws_message_injection returns empty list when server sanitises responses."""
    mock_ws = AsyncMock()
    mock_ws.send = AsyncMock(return_value=None)
    mock_ws.recv = AsyncMock(side_effect=["sanitised", "safe"])
    mock_ws.close = AsyncMock(return_value=None)

    mocker.patch("websockets.connect", return_value=mock_ws)
    mocker.patch("dolphin_pen.modules.ws_grpc.asyncio.timeout", return_value=MagicMock(
        __aenter__=AsyncMock(return_value=mock_ws),
        __aexit__=AsyncMock(return_value=False),
    ))

    findings = await scanner._check_ws_message_injection(ws_service)

    assert findings == []


# ---------------------------------------------------------------------------
# scan — gRPC checks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_grpc_reflection_with_grpcurl(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_reflection returns a MEDIUM finding when reflection responds."""
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.tool_available",
        return_value=True,
    )
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.run_tool",
        AsyncMock(
            return_value=(
                0,
                "grpc.reflection.v1alpha.ServerReflection\nhello.HelloService",
                "",
            )
        ),
    )

    findings = await scanner._check_grpc_reflection(grpc_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "reflection" in findings[0].title.lower()
    assert findings[0].cvss == 5.3


@pytest.mark.asyncio
async def test_grpc_no_grpcurl(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_reflection returns an INFO finding when grpcurl is not installed."""
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.tool_available",
        return_value=False,
    )

    findings = await scanner._check_grpc_reflection(grpc_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "grpcurl" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_grpc_reflection_disabled(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_reflection returns empty list when reflection is not available."""
    mocker.patch("dolphin_pen.modules.ws_grpc.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.run_tool",
        AsyncMock(return_value=(1, "", "server does not support reflection")),
    )

    findings = await scanner._check_grpc_reflection(grpc_service)

    assert findings == []


@pytest.mark.asyncio
async def test_grpc_unauth_method_found(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_unauth returns HIGH findings for unauthenticated methods."""
    mocker.patch("dolphin_pen.modules.ws_grpc.tool_available", return_value=True)

    # First call: list services; second: list methods; third: call method
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.run_tool",
        AsyncMock(
            side_effect=[
                (0, "hello.HelloService", ""),           # list services
                (0, "hello.HelloService/SayHello", ""),  # list methods
                (0, '{"message": "Hello"}', ""),          # call method → succeeds
            ]
        ),
    )

    findings = await scanner._check_grpc_unauth(grpc_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "SayHello" in findings[0].title


@pytest.mark.asyncio
async def test_grpc_unauth_all_protected(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_unauth returns empty list when all methods require credentials."""
    mocker.patch("dolphin_pen.modules.ws_grpc.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.run_tool",
        AsyncMock(
            side_effect=[
                (0, "hello.HelloService", ""),
                (0, "hello.HelloService/SayHello", ""),
                (1, "", "Unauthenticated"),
            ]
        ),
    )

    findings = await scanner._check_grpc_unauth(grpc_service)

    assert findings == []


@pytest.mark.asyncio
async def test_grpc_oversized_mishandled(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_oversized returns MEDIUM finding when server crashes on large payload."""
    mocker.patch("dolphin_pen.modules.ws_grpc.tool_available", return_value=True)
    mocker.patch(
        "dolphin_pen.modules.ws_grpc.run_tool",
        AsyncMock(
            side_effect=[
                (0, "hello.HelloService", ""),  # list services
                (1, "", "code = Internal desc = server error"),  # oversized payload
            ]
        ),
    )

    findings = await scanner._check_grpc_oversized(grpc_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "oversized" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_grpc_oversized_no_grpcurl(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """_check_grpc_oversized skips gracefully when grpcurl is not installed."""
    mocker.patch("dolphin_pen.modules.ws_grpc.tool_available", return_value=False)

    findings = await scanner._check_grpc_oversized(grpc_service)

    assert findings == []


# ---------------------------------------------------------------------------
# scan() — top-level dispatcher
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scan_ws_service(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """scan() with a WebSocket service returns findings from WebSocket checks."""
    # Mock all three WS checks with controlled return values
    evil_origin_finding = Service.__class__  # just need a truthy placeholder
    mocker.patch.object(
        scanner,
        "_check_ws_no_origin",
        AsyncMock(return_value=[]),
    )
    high_finding = [
        __import__("dolphin_pen.modules.base", fromlist=["RawFinding"]).RawFinding(
            module="ws_grpc",
            title="WebSocket Origin not validated",
            severity=Severity.HIGH,
            cvss=7.4,
        )
    ]
    mocker.patch.object(
        scanner,
        "_check_ws_origin_bypass",
        AsyncMock(return_value=high_finding),
    )
    mocker.patch.object(
        scanner,
        "_check_ws_message_injection",
        AsyncMock(return_value=[]),
    )

    findings = await scanner.scan(ws_service)

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "Origin" in findings[0].title


@pytest.mark.asyncio
async def test_scan_grpc_service(
    scanner: WsGrpcScanner, grpc_service: Service, mocker: MagicMock
) -> None:
    """scan() with a gRPC service dispatches to gRPC checks."""
    mocker.patch.object(scanner, "_check_grpc_reflection", AsyncMock(return_value=[]))
    mocker.patch.object(scanner, "_check_grpc_oversized", AsyncMock(return_value=[]))
    mocker.patch.object(scanner, "_check_grpc_unauth", AsyncMock(return_value=[]))

    findings = await scanner.scan(grpc_service)

    scanner._check_grpc_reflection.assert_awaited_once()
    scanner._check_grpc_oversized.assert_awaited_once()
    scanner._check_grpc_unauth.assert_awaited_once()
    assert findings == []


@pytest.mark.asyncio
async def test_scan_unknown_protocol_returns_empty(scanner: WsGrpcScanner) -> None:
    """scan() returns an empty list for unknown protocols without raising."""
    service = Service(host="127.0.0.1", port=9999, protocol=Protocol.TCP)
    findings = await scanner.scan(service)
    assert findings == []


@pytest.mark.asyncio
async def test_scan_check_exception_is_logged_not_raised(
    scanner: WsGrpcScanner, ws_service: Service, mocker: MagicMock
) -> None:
    """scan() logs exceptions from individual checks and continues, never propagating."""
    mocker.patch.object(
        scanner,
        "_check_ws_no_origin",
        AsyncMock(side_effect=RuntimeError("unexpected error")),
    )
    mocker.patch.object(scanner, "_check_ws_origin_bypass", AsyncMock(return_value=[]))
    mocker.patch.object(scanner, "_check_ws_message_injection", AsyncMock(return_value=[]))

    # Must not raise
    findings = await scanner.scan(ws_service)
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# Module-level API
# ---------------------------------------------------------------------------


def test_all_export() -> None:
    """WsGrpcScanner must be listed in __all__."""
    from dolphin_pen.modules import ws_grpc

    assert "WsGrpcScanner" in ws_grpc.__all__


def test_scanner_name_and_description() -> None:
    """WsGrpcScanner must expose name and description class attributes."""
    assert WsGrpcScanner.name == "ws_grpc"
    assert "WebSocket" in WsGrpcScanner.description
    assert "gRPC" in WsGrpcScanner.description
