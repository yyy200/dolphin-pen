"""TCP port discovery and service fingerprinting scanner."""

from __future__ import annotations

import asyncio
import shutil
import xml.etree.ElementTree as ET

import structlog

from dolphin_pen.modules.base import (
    Protocol,
    RawFinding,
    Scanner,
    Service,
    Severity,
    Target,
)

__all__ = ["PortScanner"]

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------

_CONNECT_TIMEOUT = 1.0  # seconds for initial TCP connect
_BANNER_TIMEOUT = 2.0   # seconds for banner read after connect
_BANNER_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
_BANNER_READ_SIZE = 512
_REDIS_PROBE = b"PING\r\n"


async def run_tool(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Run an external tool as a subprocess.

    Args:
        args: Command and arguments list (e.g. ``["nmap", "-sV", ...]``).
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
        name: Binary name to look up (e.g. ``"nmap"``).
    """
    return shutil.which(name) is not None


# ---------------------------------------------------------------------------
# Protocol detection helpers
# ---------------------------------------------------------------------------

_HTTP_PORTS: frozenset[int] = frozenset(
    {80, 8080, 3000, 4000, 5000, 8000, 8888, 9000, 9200}
)
_HTTPS_PORTS: frozenset[int] = frozenset({443, 4443, 8443})


def _detect_protocol(port: int, banner: str) -> Protocol:
    """Infer the application protocol from port number and banner text.

    Args:
        port: The TCP port number.
        banner: Raw text received from the service (may be empty).

    Returns:
        The most likely :class:`~dolphin_pen.modules.base.Protocol`.
    """
    if port in _HTTPS_PORTS:
        return Protocol.HTTPS
    if port in _HTTP_PORTS:
        return Protocol.HTTP
    # Redis detected by PONG reply — caller sets banner to "Redis"
    if banner == "Redis":
        return Protocol.TCP
    return Protocol.UNKNOWN


# ---------------------------------------------------------------------------
# Per-port probe
# ---------------------------------------------------------------------------

async def _probe_port(host: str, port: int) -> Service | None:
    """Attempt to open a TCP connection to *host*:*port* and grab a banner.

    Args:
        host: Hostname or IP address.
        port: TCP port number.

    Returns:
        A :class:`~dolphin_pen.modules.base.Service` if the port is open,
        ``None`` if it is closed or filtered.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=_CONNECT_TIMEOUT,
        )
    except (TimeoutError, ConnectionRefusedError, OSError) as exc:
        log.debug("port.closed", host=host, port=port, reason=type(exc).__name__)
        return None

    banner = ""
    try:
        # Special handling for Redis
        if port == 6379:
            writer.write(_REDIS_PROBE)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(_BANNER_READ_SIZE), timeout=_BANNER_TIMEOUT)
            if b"+PONG" in data:
                banner = "Redis"
            else:
                banner = data.decode(errors="replace").strip()
        else:
            writer.write(_BANNER_PROBE)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(_BANNER_READ_SIZE), timeout=_BANNER_TIMEOUT)
            banner = data.decode(errors="replace").strip()
    except (TimeoutError, OSError, ConnectionResetError) as exc:
        log.debug("port.banner_failed", host=host, port=port, reason=type(exc).__name__)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass

    protocol = _detect_protocol(port, banner)
    log.debug("port.open", host=host, port=port, protocol=protocol.value, banner=banner[:60])
    return Service(host=host, port=port, protocol=protocol, banner=banner)


# ---------------------------------------------------------------------------
# nmap XML parser
# ---------------------------------------------------------------------------

def _parse_nmap_xml(xml_text: str) -> tuple[str, str]:
    """Extract service product and version strings from nmap XML output.

    Args:
        xml_text: Raw XML string from ``nmap -oX -``.

    Returns:
        A 2-tuple of ``(product, version)``; either may be an empty string.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        log.warning("nmap.xml_parse_error", xml_snippet=xml_text[:120])
        return "", ""

    product = ""
    version = ""
    for port_el in root.iter("port"):
        service_el = port_el.find("service")
        if service_el is not None:
            product = service_el.get("product", "")
            version = service_el.get("version", "")
            break
    return product, version


# ---------------------------------------------------------------------------
# PortScanner
# ---------------------------------------------------------------------------

class PortScanner(Scanner):
    """TCP port discovery and service fingerprinting scanner.

    :py:meth:`discover` concurrently probes :py:attr:`DEFAULT_PORTS` on the
    given target, grabs banners, and returns a :class:`Service` list for
    every open port.

    :py:meth:`scan` accepts a single known :class:`Service` and enriches it
    with ``nmap -sV`` data when the ``nmap`` binary is available on PATH.
    """

    name = "port"
    description = "TCP port discovery and service fingerprinting"

    DEFAULT_PORTS: list[int] = [
        21, 22, 23, 25, 53, 80, 443, 3000, 3306, 4000,
        4443, 5000, 5432, 6379, 8000, 8080, 8443, 8888, 9000, 9200,
    ]

    async def discover(self, target: Target) -> list[Service]:
        """Probe all :py:attr:`DEFAULT_PORTS` concurrently and return open services.

        Each port is probed with a 1 s connect timeout.  Closed/filtered ports
        are silently skipped.  An optional banner grab (2 s timeout) determines
        the application protocol.

        Args:
            target: The host to probe (must be localhost per ScopeGuard).

        Returns:
            A list of :class:`~dolphin_pen.modules.base.Service` objects for
            every open port.
        """
        log.debug("port.discover.started", target=str(target), ports=self.DEFAULT_PORTS)

        results = await asyncio.gather(
            *[_probe_port(target.host, port) for port in self.DEFAULT_PORTS],
            return_exceptions=True,
        )

        services: list[Service] = []
        for port, result in zip(self.DEFAULT_PORTS, results, strict=False):
            if isinstance(result, BaseException):
                log.warning(
                    "port.probe_exception",
                    host=target.host,
                    port=port,
                    error=str(result),
                )
            elif result is not None:
                services.append(result)

        log.debug(
            "port.discover.finished",
            target=str(target),
            open_count=len(services),
        )
        return services

    async def scan(self, service: Service) -> list[RawFinding]:
        """Deeply scan a single *service* and return findings.

        If ``nmap`` is available on PATH, runs ``nmap -sV`` to obtain version
        information.  Always returns at least one INFO-level finding recording
        that the port is open.

        Args:
            service: The service to scan (typically from :py:meth:`discover`).

        Returns:
            A non-empty list of :class:`~dolphin_pen.modules.base.RawFinding`
            objects.
        """
        version_detail = ""

        if tool_available("nmap"):
            log.debug("port.scan.nmap", host=service.host, port=service.port)
            try:
                rc, stdout, stderr = await run_tool(
                    ["nmap", "-sV", "-p", str(service.port), service.host, "-oX", "-"],
                    timeout=60,
                )
                if rc == 0:
                    product, version = _parse_nmap_xml(stdout)
                    if product or version:
                        version_detail = f"{product} {version}".strip()
                        service.version = version_detail
                        if not service.banner:
                            service.banner = version_detail
                else:
                    log.warning(
                        "port.scan.nmap_failed",
                        host=service.host,
                        port=service.port,
                        stderr=stderr[:200],
                    )
            except TimeoutError:
                log.warning(
                    "port.scan.nmap_timeout", host=service.host, port=service.port
                )
        else:
            log.debug("port.scan.nmap_unavailable", host=service.host, port=service.port)

        title = f"Port open: {service.port}/{service.protocol.value}"
        description_parts = [
            f"Open TCP port {service.port} detected on {service.host}.",
            f"Protocol: {service.protocol.value}.",
        ]
        if service.banner:
            description_parts.append(f"Banner: {service.banner[:256]}")
        if version_detail:
            description_parts.append(f"Version: {version_detail}")

        finding = RawFinding(
            module=self.name,
            title=title,
            severity=Severity.INFO,
            cvss=0.0,
            description=" ".join(description_parts),
            evidence={
                "host": service.host,
                "port": service.port,
                "protocol": service.protocol.value,
                "banner": service.banner,
                "version": service.version,
            },
        )
        return [finding]
