"""Banner grab and tech-stack heuristics for dolphin_pen.

This module provides lightweight, non-destructive probes that collect
service metadata *before* any full scanner module is invoked.
"""

from __future__ import annotations

import asyncio

import structlog

__all__ = ["grab_banner"]

log = structlog.get_logger(__name__)

_HTTP_PROBE: bytes = b"HEAD / HTTP/1.0\r\n\r\n"
_MAX_BANNER_BYTES: int = 512


async def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Open a TCP connection, send an HTTP HEAD request, and return the banner.

    Sends a minimal ``HEAD / HTTP/1.0`` probe and reads up to the first
    512 bytes of the response.  The raw bytes are decoded with
    ``errors="replace"`` so that binary protocols return something
    useful rather than raising.

    On any network error (connection refused, timeout, reset) an empty
    string is returned and the failure is logged at DEBUG level — callers
    should treat an empty banner as "no information available" rather than
    an error condition.

    Args:
        host: Hostname or IP address to connect to.  Must be within
            ``127.0.0.0/8`` or ``::1`` (caller is responsible for
            enforcing scope).
        port: TCP port number to probe.
        timeout: Maximum seconds to wait for both the connection and the
            banner read.  Defaults to ``2.0``.

    Returns:
        The first 512 bytes of the service response decoded as a UTF-8
        string (with replacement characters for non-decodable bytes), or
        an empty string if the connection failed or timed out.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
    except (TimeoutError, ConnectionRefusedError, OSError) as exc:
        log.debug(
            "fingerprint.connect_failed",
            host=host,
            port=port,
            reason=type(exc).__name__,
        )
        return ""

    banner = ""
    try:
        writer.write(_HTTP_PROBE)
        await writer.drain()
        data = await asyncio.wait_for(
            reader.read(_MAX_BANNER_BYTES),
            timeout=timeout,
        )
        banner = data.decode(errors="replace")
    except (TimeoutError, OSError, ConnectionResetError) as exc:
        log.debug(
            "fingerprint.read_failed",
            host=host,
            port=port,
            reason=type(exc).__name__,
        )
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass

    log.debug(
        "fingerprint.banner",
        host=host,
        port=port,
        banner_len=len(banner),
        snippet=banner[:60].replace("\r\n", " "),
    )
    return banner
