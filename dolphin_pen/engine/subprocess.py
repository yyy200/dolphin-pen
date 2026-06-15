"""Shared async subprocess helpers for scanner and exploit modules.

Centralises the ``run_tool`` / ``tool_available`` pair that several modules
previously duplicated.  Modules should import these names so external-tool
invocation (nmap, sqlmap, nuclei, grpcurl, …) behaves identically everywhere.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil

import structlog

__all__ = ["run_tool", "tool_available"]

log = structlog.get_logger(__name__)


async def run_tool(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Run an external tool as a subprocess and capture its output.

    Args:
        args: Command and arguments to execute (e.g. ``["nmap", "-sV", ...]``).
        timeout: Maximum seconds to wait before killing the process.

    Returns:
        A 3-tuple of ``(returncode, stdout, stderr)``.  ``returncode`` is the
        process exit status (``0`` if the process reported ``None``).

    Raises:
        asyncio.TimeoutError: If the subprocess exceeds *timeout* seconds.  The
            process is killed before the exception propagates.
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except TimeoutError:
        proc.kill()
        # Reap the killed process so we don't leak a zombie / pending transport.
        with contextlib.suppress(ProcessLookupError):
            await proc.wait()
        raise
    return (
        proc.returncode or 0,
        stdout_bytes.decode(errors="replace"),
        stderr_bytes.decode(errors="replace"),
    )


def tool_available(name: str) -> bool:
    """Return ``True`` if *name* resolves to an executable on ``$PATH``.

    Args:
        name: Binary name to look up (e.g. ``"nmap"``, ``"sqlmap"``).
    """
    return shutil.which(name) is not None
