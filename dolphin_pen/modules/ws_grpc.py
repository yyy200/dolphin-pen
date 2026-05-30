"""WebSocket and gRPC security scanner."""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
from typing import Any

import structlog

from dolphin_pen.modules.base import (
    Protocol,
    RawFinding,
    Scanner,
    Service,
    Severity,
    Target,
)

__all__ = ["WsGrpcScanner"]

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Subprocess helpers (mirrors port.py pattern from SKILLS.md)
# ---------------------------------------------------------------------------

_WS_CONNECT_TIMEOUT = 3.0  # seconds for WebSocket connection attempts
_WS_MESSAGE_TIMEOUT = 5.0  # seconds to wait for a message echo
_GRPC_CONNECT_TIMEOUT = 2.0  # seconds for gRPC channel_ready

_WS_PATHS = ["/ws", "/websocket", "/socket"]


async def run_tool(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Run an external tool as a subprocess.

    Args:
        args: Command and arguments list (e.g. ``["grpcurl", "-plaintext", ...]``).
        timeout: Maximum number of seconds to wait for the process.

    Returns:
        A 3-tuple of ``(returncode, stdout, stderr)``.

    Raises:
        asyncio.TimeoutError: If the subprocess exceeds *timeout* seconds.
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        raise
    return proc.returncode or 0, stdout.decode(), stderr.decode()


def tool_available(name: str) -> bool:
    """Return True if *name* is resolvable via PATH.

    Args:
        name: Binary name to look up (e.g. ``"grpcurl"``).
    """
    return shutil.which(name) is not None


# ---------------------------------------------------------------------------
# WsGrpcScanner
# ---------------------------------------------------------------------------


class WsGrpcScanner(Scanner):
    """WebSocket and gRPC security scanner.

    :py:meth:`discover` probes for live WebSocket endpoints and gRPC channels.
    :py:meth:`scan` performs security checks appropriate to the service protocol.

    WebSocket checks:
    - Missing Origin header acceptance
    - Evil-Origin bypass
    - Message injection / unsanitised echo

    gRPC checks (require ``grpcurl`` on PATH):
    - Server reflection enabled
    - Unauthenticated method calls
    - Oversized payload handling
    """

    name = "ws_grpc"
    description = "WebSocket and gRPC security scanner"

    # ------------------------------------------------------------------
    # discover
    # ------------------------------------------------------------------

    async def discover(self, target: Target) -> list[Service]:
        """Probe *target* for live WebSocket endpoints and gRPC channels.

        Makes lightweight connection attempts only.  All errors are caught
        and logged at DEBUG level so that closed ports never propagate as
        unhandled exceptions.

        Args:
            target: The host and port to probe (must be localhost).

        Returns:
            A (possibly empty) list of :class:`~dolphin_pen.modules.base.Service`
            objects for each protocol detected.
        """
        log.debug("ws_grpc.discover.started", target=str(target))
        services: list[Service] = []

        ws_found = await self._probe_websocket(target)
        if ws_found:
            services.append(ws_found)

        grpc_found = await self._probe_grpc(target)
        if grpc_found:
            services.append(grpc_found)

        log.debug(
            "ws_grpc.discover.finished",
            target=str(target),
            found=[s.protocol.value for s in services],
        )
        return services

    async def _probe_websocket(self, target: Target) -> Service | None:
        """Attempt WebSocket connections on known paths.

        Args:
            target: Host and port to probe.

        Returns:
            A WebSocket :class:`Service` if any path responds, else ``None``.
        """
        import websockets

        for path in _WS_PATHS:
            url = f"ws://{target.host}:{target.port}{path}"
            try:
                async with asyncio.timeout(_WS_CONNECT_TIMEOUT):
                    async with websockets.connect(url):
                        log.debug("ws_grpc.ws_found", url=url)
                        return Service(
                            host=target.host,
                            port=target.port,
                            protocol=Protocol.WEBSOCKET,
                            banner=path,
                        )
            except Exception as exc:
                log.debug(
                    "ws_grpc.ws_probe_failed",
                    url=url,
                    reason=type(exc).__name__,
                )
        return None

    async def _probe_grpc(self, target: Target) -> Service | None:
        """Attempt to open a gRPC insecure channel and await readiness.

        Args:
            target: Host and port to probe.

        Returns:
            A gRPC :class:`Service` if the channel becomes ready, else ``None``.
        """
        try:
            import grpc.aio

            channel = grpc.aio.insecure_channel(f"{target.host}:{target.port}")
            try:
                await asyncio.wait_for(channel.channel_ready(), timeout=_GRPC_CONNECT_TIMEOUT)
                log.debug("ws_grpc.grpc_found", host=target.host, port=target.port)
                return Service(
                    host=target.host,
                    port=target.port,
                    protocol=Protocol.GRPC,
                )
            except (TimeoutError, Exception) as exc:
                log.debug(
                    "ws_grpc.grpc_probe_failed",
                    host=target.host,
                    port=target.port,
                    reason=type(exc).__name__,
                )
                return None
            finally:
                with contextlib.suppress(Exception):
                    await channel.close()
        except Exception as exc:
            log.debug(
                "ws_grpc.grpc_import_or_connect_failed",
                host=target.host,
                port=target.port,
                reason=type(exc).__name__,
            )
            return None

    # ------------------------------------------------------------------
    # scan (dispatcher)
    # ------------------------------------------------------------------

    async def scan(self, service: Service) -> list[RawFinding]:
        """Deeply scan *service* and return security findings.

        Dispatches to WebSocket or gRPC check suites depending on
        :py:attr:`service.protocol`.  Unknown protocols produce an empty list.

        Args:
            service: The service to scan (typically from :py:meth:`discover`).

        Returns:
            A (possibly empty) list of :class:`~dolphin_pen.modules.base.RawFinding`
            objects.
        """
        log.debug(
            "ws_grpc.scan.started",
            host=service.host,
            port=service.port,
            protocol=service.protocol.value,
        )

        findings: list[RawFinding] = []

        if service.protocol == Protocol.WEBSOCKET:
            check_fns = [
                self._check_ws_no_origin,
                self._check_ws_origin_bypass,
                self._check_ws_message_injection,
            ]
            results: list[Any] = await asyncio.gather(
                *[fn(service) for fn in check_fns],
                return_exceptions=True,
            )
            for fn, result in zip(check_fns, results, strict=False):
                if isinstance(result, BaseException):
                    log.warning(
                        "ws_grpc.check_exception",
                        check=fn.__name__,
                        error=str(result),
                    )
                else:
                    findings.extend(result)

        elif service.protocol == Protocol.GRPC:
            # gRPC checks are sequential — later checks depend on reflection output
            for check_fn in [
                self._check_grpc_reflection,
                self._check_grpc_oversized,
            ]:
                try:
                    findings.extend(await check_fn(service))
                except Exception as exc:
                    log.warning(
                        "ws_grpc.check_exception",
                        check=check_fn.__name__,
                        error=str(exc),
                    )

            # _check_grpc_unauth requires reflection output; run after reflection
            try:
                findings.extend(await self._check_grpc_unauth(service))
            except Exception as exc:
                log.warning(
                    "ws_grpc.check_exception",
                    check="_check_grpc_unauth",
                    error=str(exc),
                )

        log.debug(
            "ws_grpc.scan.finished",
            host=service.host,
            port=service.port,
            finding_count=len(findings),
        )
        return findings

    # ------------------------------------------------------------------
    # WebSocket checks
    # ------------------------------------------------------------------

    async def _check_ws_no_origin(self, service: Service) -> list[RawFinding]:
        """Check whether the server accepts WebSocket upgrades with no Origin header.

        A server that does not require an Origin header is susceptible to
        cross-site WebSocket hijacking from any page the victim browses to.

        Args:
            service: The WebSocket service to check.

        Returns:
            A MEDIUM finding if the server accepts the connection, else ``[]``.
        """
        import websockets

        path = service.banner if service.banner.startswith("/") else "/ws"
        url = f"ws://{service.host}:{service.port}{path}"

        try:
            async with asyncio.timeout(_WS_CONNECT_TIMEOUT):
                async with websockets.connect(url, additional_headers={}):
                    log.debug("ws_grpc.no_origin_accepted", url=url)
                    return [
                        RawFinding(
                            module=self.name,
                            title="WebSocket upgrade accepted without Origin header",
                            severity=Severity.MEDIUM,
                            cvss=5.4,
                            description=(
                                f"The WebSocket server at {url} accepted an upgrade "
                                "request that contained no Origin header. This allows "
                                "cross-site WebSocket hijacking (CSWSH) from any "
                                "web page the authenticated user visits."
                            ),
                            remediation=(
                                "Validate the Origin header on upgrade requests and "
                                "reject connections from untrusted origins."
                            ),
                            evidence={"url": url, "origin_sent": None},
                        )
                    ]
        except Exception as exc:
            log.debug(
                "ws_grpc.no_origin_rejected",
                url=url,
                reason=type(exc).__name__,
            )
            return []

    async def _check_ws_origin_bypass(self, service: Service) -> list[RawFinding]:
        """Check whether the server accepts WebSocket connections from an evil Origin.

        If the server does not validate the Origin header, an attacker-controlled
        web page can establish a WebSocket connection on behalf of an authenticated
        user (CSWSH).

        Args:
            service: The WebSocket service to check.

        Returns:
            A HIGH finding if the evil origin is accepted, else ``[]``.
        """
        import websockets

        path = service.banner if service.banner.startswith("/") else "/ws"
        url = f"ws://{service.host}:{service.port}{path}"
        evil_origin = "https://evil.com"

        try:
            async with asyncio.timeout(_WS_CONNECT_TIMEOUT):
                async with websockets.connect(
                    url,
                    additional_headers={"Origin": evil_origin},
                ):
                    log.debug(
                        "ws_grpc.evil_origin_accepted",
                        url=url,
                        origin=evil_origin,
                    )
                    return [
                        RawFinding(
                            module=self.name,
                            title="WebSocket Origin not validated",
                            severity=Severity.HIGH,
                            cvss=7.4,
                            description=(
                                f"The WebSocket server at {url} accepted a connection "
                                f"with Origin: {evil_origin}. The server does not "
                                "enforce Origin-based access control, enabling "
                                "cross-site WebSocket hijacking attacks."
                            ),
                            remediation=(
                                "Implement an allowlist of trusted origins and reject "
                                "WebSocket upgrade requests from unknown origins."
                            ),
                            evidence={"url": url, "origin_sent": evil_origin},
                        )
                    ]
        except Exception as exc:
            log.debug(
                "ws_grpc.evil_origin_rejected",
                url=url,
                reason=type(exc).__name__,
            )
            return []

    async def _check_ws_message_injection(self, service: Service) -> list[RawFinding]:
        """Check whether the server echoes messages without sanitisation.

        Sends a JSON privilege-escalation payload and an XSS probe.  If the
        server echoes either payload back unchanged the service may be
        vulnerable to message injection or stored XSS via WebSocket.

        Args:
            service: The WebSocket service to check.

        Returns:
            A MEDIUM finding if unsanitised echo is detected, else ``[]``.
        """
        import websockets

        path = service.banner if service.banner.startswith("/") else "/ws"
        url = f"ws://{service.host}:{service.port}{path}"

        payloads = [
            json.dumps({"admin": True, "role": "admin"}),
            "<script>alert(1)</script>",
        ]

        try:
            async with asyncio.timeout(_WS_CONNECT_TIMEOUT):
                ws = await websockets.connect(url)
        except Exception as exc:
            log.debug(
                "ws_grpc.message_injection_connect_failed",
                url=url,
                reason=type(exc).__name__,
            )
            return []

        echoed: list[str] = []
        try:
            for payload in payloads:
                try:
                    await asyncio.wait_for(ws.send(payload), timeout=_WS_MESSAGE_TIMEOUT)
                    response = await asyncio.wait_for(
                        ws.recv(), timeout=_WS_MESSAGE_TIMEOUT
                    )
                    response_str = (
                        response if isinstance(response, str) else response.decode(errors="replace")
                    )
                    if payload in response_str:
                        echoed.append(payload)
                        log.debug(
                            "ws_grpc.message_echoed",
                            url=url,
                            payload=payload[:80],
                        )
                except Exception as exc:
                    log.debug(
                        "ws_grpc.message_send_failed",
                        url=url,
                        reason=type(exc).__name__,
                    )
        finally:
            with contextlib.suppress(Exception):
                await ws.close()

        if echoed:
            return [
                RawFinding(
                    module=self.name,
                    title="WebSocket message injection",
                    severity=Severity.MEDIUM,
                    cvss=6.1,
                    description=(
                        f"The WebSocket server at {url} echoed the following "
                        f"payloads back without sanitisation: {echoed!r}. "
                        "This may enable privilege escalation via JSON injection "
                        "or stored/reflected XSS delivered over WebSocket."
                    ),
                    remediation=(
                        "Validate and sanitise all incoming WebSocket messages "
                        "on the server side before echoing or broadcasting them."
                    ),
                    evidence={"url": url, "echoed_payloads": echoed},
                )
            ]
        return []

    # ------------------------------------------------------------------
    # gRPC checks
    # ------------------------------------------------------------------

    async def _check_grpc_reflection(self, service: Service) -> list[RawFinding]:
        """Check whether gRPC server reflection is enabled.

        An exposed reflection API allows attackers to enumerate all services
        and methods without prior knowledge of the .proto definitions.

        Args:
            service: The gRPC service to check.

        Returns:
            A MEDIUM finding if reflection responds, an INFO finding if
            ``grpcurl`` is not installed, or ``[]`` if reflection is absent.
        """
        if not tool_available("grpcurl"):
            log.warning("ws_grpc.grpcurl_missing", effect="reflection check skipped")
            return [
                RawFinding(
                    module=self.name,
                    title="grpcurl not installed, gRPC reflection check skipped",
                    severity=Severity.INFO,
                    cvss=0.0,
                    description=(
                        "The grpcurl binary was not found on PATH. "
                        "Install grpcurl to enable gRPC reflection and "
                        "unauthenticated-call checks."
                    ),
                    remediation="Install grpcurl: https://github.com/fullstorydev/grpcurl",
                    evidence={"tool": "grpcurl"},
                )
            ]

        try:
            rc, stdout, stderr = await run_tool(
                ["grpcurl", "-plaintext", f"{service.host}:{service.port}", "list"],
                timeout=10,
            )
        except TimeoutError:
            log.warning(
                "ws_grpc.grpcurl_timeout",
                host=service.host,
                port=service.port,
            )
            return []

        if rc == 0 and stdout.strip():
            log.debug(
                "ws_grpc.reflection_found",
                host=service.host,
                port=service.port,
                services=stdout.strip(),
            )
            return [
                RawFinding(
                    module=self.name,
                    title="gRPC server reflection enabled",
                    severity=Severity.MEDIUM,
                    cvss=5.3,
                    description=(
                        f"gRPC server reflection is enabled on "
                        f"{service.host}:{service.port}. "
                        "The following services were enumerated without credentials: "
                        f"{stdout.strip()}"
                    ),
                    remediation=(
                        "Disable server reflection in production "
                        "(remove grpc.reflection.v1alpha.ServerReflection from "
                        "your server registration) or restrict it behind authentication."
                    ),
                    evidence={
                        "host": service.host,
                        "port": service.port,
                        "services": stdout.strip().splitlines(),
                    },
                )
            ]

        log.debug(
            "ws_grpc.reflection_not_found",
            host=service.host,
            port=service.port,
            rc=rc,
            stderr=stderr[:200],
        )
        return []

    async def _check_grpc_unauth(self, service: Service) -> list[RawFinding]:
        """Attempt unauthenticated calls against each method found via reflection.

        Requires ``grpcurl`` on PATH and server reflection to be enabled.  For
        each service/method pair discovered, it attempts a call without any
        credentials.  A successful (non-error) response indicates the method
        does not enforce authentication.

        Args:
            service: The gRPC service to check.

        Returns:
            HIGH findings for each method that responds without authentication.
        """
        if not tool_available("grpcurl"):
            log.debug("ws_grpc.grpcurl_missing_unauth_skip")
            return []

        # First enumerate services via reflection
        try:
            rc, stdout, _stderr = await run_tool(
                ["grpcurl", "-plaintext", f"{service.host}:{service.port}", "list"],
                timeout=10,
            )
        except TimeoutError:
            return []

        if rc != 0 or not stdout.strip():
            return []

        service_names = [s.strip() for s in stdout.strip().splitlines() if s.strip()]
        findings: list[RawFinding] = []

        for svc_name in service_names:
            # List methods for this service
            try:
                rc2, methods_out, _stderr2 = await run_tool(
                    [
                        "grpcurl",
                        "-plaintext",
                        f"{service.host}:{service.port}",
                        "list",
                        svc_name,
                    ],
                    timeout=10,
                )
            except TimeoutError:
                continue

            if rc2 != 0 or not methods_out.strip():
                continue

            methods = [m.strip() for m in methods_out.strip().splitlines() if m.strip()]
            for method in methods:
                try:
                    rc3, _out3, _err3 = await run_tool(
                        [
                            "grpcurl",
                            "-plaintext",
                            f"{service.host}:{service.port}",
                            method,
                        ],
                        timeout=10,
                    )
                except TimeoutError:
                    continue

                # rc=0 means the call succeeded without credentials
                if rc3 == 0:
                    log.debug(
                        "ws_grpc.unauth_method_succeeded",
                        method=method,
                        host=service.host,
                        port=service.port,
                    )
                    findings.append(
                        RawFinding(
                            module=self.name,
                            title=f"Unauthenticated gRPC method: {method}",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            description=(
                                f"The gRPC method {method!r} on "
                                f"{service.host}:{service.port} responded "
                                "successfully without any credentials. "
                                "This may expose sensitive operations to "
                                "unauthenticated callers."
                            ),
                            remediation=(
                                "Apply authentication interceptors (e.g. JWT / mTLS) "
                                f"to all gRPC methods, including {method!r}."
                            ),
                            evidence={
                                "host": service.host,
                                "port": service.port,
                                "method": method,
                            },
                        )
                    )

        return findings

    async def _check_grpc_oversized(self, service: Service) -> list[RawFinding]:
        """Send a 1 MB payload via grpcurl to test oversized-message handling.

        A server that crashes or returns a 5xx-equivalent gRPC status code
        instead of RESOURCE_EXHAUSTED / MAX_RECV_MSG_SIZE indicates that
        large payloads are not properly rejected.

        Args:
            service: The gRPC service to check.

        Returns:
            A MEDIUM finding if the server mishandles the oversized payload,
            else ``[]``.
        """
        if not tool_available("grpcurl"):
            log.debug("ws_grpc.grpcurl_missing_oversized_skip")
            return []

        # First enumerate a service to call
        try:
            rc_list, stdout_list, _ = await run_tool(
                ["grpcurl", "-plaintext", f"{service.host}:{service.port}", "list"],
                timeout=10,
            )
        except TimeoutError:
            return []

        if rc_list != 0 or not stdout_list.strip():
            log.debug("ws_grpc.oversized_no_services", host=service.host, port=service.port)
            return []

        svc_names = [s.strip() for s in stdout_list.strip().splitlines() if s.strip()]
        first_service = svc_names[0]

        # Build a 1 MB JSON string payload
        one_mb_value = "A" * (1024 * 1024)
        payload = json.dumps({"data": one_mb_value})

        try:
            rc, _stdout, stderr = await run_tool(
                [
                    "grpcurl",
                    "-plaintext",
                    "-d",
                    payload,
                    f"{service.host}:{service.port}",
                    first_service,
                ],
                timeout=15,
            )
        except TimeoutError:
            log.warning(
                "ws_grpc.oversized_timeout",
                host=service.host,
                port=service.port,
            )
            return []

        # A crash-like response (rc != 0 and a 5xx-level gRPC code in stderr)
        _CRASH_INDICATORS = (
            "Internal",
            "Unavailable",
            "ResourceExhausted",
            "code = Internal",
            "code = Unavailable",
        )
        server_mishandled = rc != 0 and any(
            ind in stderr for ind in _CRASH_INDICATORS
        )

        if server_mishandled:
            log.debug(
                "ws_grpc.oversized_mishandled",
                host=service.host,
                port=service.port,
                rc=rc,
                stderr=stderr[:200],
            )
            return [
                RawFinding(
                    module=self.name,
                    title="gRPC oversized payload not rejected",
                    severity=Severity.MEDIUM,
                    cvss=5.3,
                    description=(
                        f"The gRPC server at {service.host}:{service.port} "
                        "returned a server-error status (Internal/Unavailable) "
                        "when sent a 1 MB payload, rather than a client-error "
                        "status such as RESOURCE_EXHAUSTED or "
                        "MAX_RECV_MSG_SIZE_EXCEEDED. "
                        "This may indicate missing ingress size limits."
                    ),
                    remediation=(
                        "Set grpc.max_receive_message_length on the server to "
                        "enforce an appropriate maximum payload size and return "
                        "RESOURCE_EXHAUSTED to the caller."
                    ),
                    evidence={
                        "host": service.host,
                        "port": service.port,
                        "payload_size_bytes": len(payload),
                        "grpc_rc": rc,
                        "stderr": stderr[:500],
                    },
                )
            ]

        return []
