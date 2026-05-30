"""Base dataclasses and Scanner ABC for all dolphin_pen modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

__all__ = [
    "Protocol",
    "Severity",
    "Target",
    "Service",
    "RawFinding",
    "Scanner",
]


class Protocol(StrEnum):
    """Network protocol understood by dolphin_pen modules."""

    HTTP = "http"
    HTTPS = "https"
    GRPC = "grpc"
    WEBSOCKET = "ws"
    TCP = "tcp"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    """Finding severity level mapped to CVSS ranges.

    CRITICAL 9.0–10.0 | HIGH 7.0–8.9 | MEDIUM 4.0–6.9 | LOW 0.1–3.9 | INFO 0.0
    """

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Target(BaseModel):
    """A scan target expressed as host + port.

    ``str(target)`` returns ``"host:port"`` for use in log messages and
    display output.
    """

    host: str
    port: int

    def __str__(self) -> str:
        """Return ``host:port`` representation."""
        return f"{self.host}:{self.port}"


class Service(BaseModel):
    """A discovered service on a target host.

    Produced by :py:meth:`Scanner.discover` and consumed by
    :py:meth:`Scanner.scan` as well as all :py:class:`~dolphin_pen.exploits.base.Exploit`
    implementations.
    """

    host: str
    port: int
    protocol: Protocol
    banner: str = ""
    version: str = ""


class RawFinding(BaseModel):
    """A single raw finding emitted by a scanner module.

    ``cvss`` is validated to the 0.0–10.0 range. ``evidence`` is an
    arbitrary JSON-serialisable dict that preserves raw response data for
    report rendering.
    """

    id: UUID = Field(default_factory=uuid4)
    module: str
    title: str
    severity: Severity
    cvss: float = Field(ge=0.0, le=10.0)
    description: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str = ""


class Scanner(ABC):
    """Abstract base class for all dolphin_pen scanner modules.

    Subclasses must declare :py:attr:`name` and :py:attr:`description` as
    class-level strings and implement both abstract methods.

    All network I/O inside subclass implementations **must** use
    ``httpx.AsyncClient`` and respect the project's :class:`ScopeGuard`.
    """

    name: str
    description: str

    @abstractmethod
    async def discover(self, target: Target) -> list[Service]:
        """Probe *target* and return the services found.

        This is the lightweight detection pass.  Implementations should
        only make enough requests to identify open ports / protocols —
        not a full vulnerability scan.

        Args:
            target: The host and port to probe.

        Returns:
            A (possibly empty) list of :class:`Service` objects.
        """

    @abstractmethod
    async def scan(self, service: Service) -> list[RawFinding]:
        """Deeply scan *service* and return all findings.

        Implementations run the full module logic: fingerprinting,
        misconfiguration checks, and passive vulnerability detection.
        They must **not** perform any writes or send real credentials —
        those belong in :class:`~dolphin_pen.exploits.base.Exploit`.

        Args:
            service: The service to scan (typically produced by
                :py:meth:`discover`).

        Returns:
            A (possibly empty) list of :class:`RawFinding` objects.
        """
