"""Web application security scanner using ZAP and HTTP header checks."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx
import structlog

from dolphin_pen.engine.ratelimit import request_event_hooks
from dolphin_pen.modules.base import (
    Protocol,
    RawFinding,
    Scanner,
    Service,
    Severity,
    Target,
)

__all__ = ["WebAppScanner"]

log = structlog.get_logger(__name__)


def _throttled_client(**kwargs: Any) -> httpx.AsyncClient:
    """Build an ``AsyncClient`` that respects the active scan rate limiter."""
    return httpx.AsyncClient(event_hooks=request_event_hooks(), **kwargs)

_DEFAULT_TIMEOUT = 10.0
_ZAP_SPIDER_TIMEOUT = 60
_ZAP_ASCAN_TIMEOUT = 120
_ZAP_POLL_INTERVAL = 2


def _zap_base_url() -> str:
    """Return the ZAP API base URL from the environment.

    Reads ``DOLPHIN_PEN_ZAP`` env var, defaulting to ``http://localhost:8080``.
    """
    return os.environ.get("DOLPHIN_PEN_ZAP", "http://localhost:8080")


def _target_url(service: Service) -> str:
    """Construct the HTTP target URL from a Service object.

    Args:
        service: The service whose host/port identify the target.

    Returns:
        A URL string such as ``http://127.0.0.1:5000``.
    """
    return f"http://{service.host}:{service.port}"


def _make_info_finding(title: str, description: str = "") -> RawFinding:
    """Build an INFO-level RawFinding with CVSS 0.0.

    Args:
        title: Short finding title.
        description: Optional longer description.

    Returns:
        A :class:`~dolphin_pen.modules.base.RawFinding` at INFO severity.
    """
    return RawFinding(
        module="webapp",
        title=title,
        severity=Severity.INFO,
        cvss=0.0,
        description=description,
    )


# ---------------------------------------------------------------------------
# Header checks (always run, no ZAP required)
# ---------------------------------------------------------------------------

async def _check_clickjacking(client: httpx.AsyncClient, url: str) -> list[RawFinding]:
    """Check for clickjacking protection headers on the root path.

    Inspects ``X-Frame-Options`` and the ``frame-ancestors`` directive in
    ``Content-Security-Policy``.  Absence of both → MEDIUM finding.

    Args:
        client: Async HTTP client to use.
        url: Base URL of the target (e.g. ``http://127.0.0.1:5000``).

    Returns:
        A list containing one MEDIUM :class:`~dolphin_pen.modules.base.RawFinding`
        if the protection is absent, otherwise an empty list.
    """
    try:
        resp = await client.get(f"{url}/", follow_redirects=True)
    except (httpx.ConnectError, httpx.TimeoutException) as exc:
        log.debug("webapp.clickjacking.error", url=url, error=str(exc))
        return []

    headers = resp.headers
    has_xfo = "x-frame-options" in headers
    csp = headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp

    if has_xfo or has_frame_ancestors:
        log.debug("webapp.clickjacking.protected", url=url)
        return []

    log.info("webapp.clickjacking.detected", url=url)
    return [
        RawFinding(
            module="webapp",
            title="Clickjacking: X-Frame-Options / CSP frame-ancestors absent",
            severity=Severity.MEDIUM,
            cvss=6.1,
            description=(
                "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors "
                "directive is present.  The page can be embedded in an iframe by any "
                "origin, enabling clickjacking attacks."
            ),
            evidence={
                "url": f"{url}/",
                "x_frame_options": headers.get("x-frame-options"),
                "content_security_policy": csp or None,
            },
            remediation=(
                "Add `X-Frame-Options: DENY` or `Content-Security-Policy: "
                "frame-ancestors 'none'` to all HTTP responses."
            ),
        )
    ]


async def _check_mime_sniffing(client: httpx.AsyncClient, url: str) -> list[RawFinding]:
    """Check that ``X-Content-Type-Options: nosniff`` is present.

    Absence of this header allows browsers to MIME-sniff responses, which
    can enable content-type confusion attacks.

    Args:
        client: Async HTTP client to use.
        url: Base URL of the target.

    Returns:
        A list with one LOW :class:`~dolphin_pen.modules.base.RawFinding` if
        the header is absent, otherwise an empty list.
    """
    try:
        resp = await client.get(f"{url}/", follow_redirects=True)
    except (httpx.ConnectError, httpx.TimeoutException) as exc:
        log.debug("webapp.mime_sniffing.error", url=url, error=str(exc))
        return []

    headers = resp.headers
    xcto = headers.get("x-content-type-options", "")
    if xcto.lower() == "nosniff":
        log.debug("webapp.mime_sniffing.protected", url=url)
        return []

    log.info("webapp.mime_sniffing.detected", url=url)
    return [
        RawFinding(
            module="webapp",
            title="MIME sniffing not prevented",
            severity=Severity.LOW,
            cvss=4.3,
            description=(
                "The X-Content-Type-Options: nosniff header is absent.  "
                "Browsers may MIME-sniff the response content type, enabling "
                "content-type confusion attacks."
            ),
            evidence={
                "url": f"{url}/",
                "x_content_type_options": xcto or None,
            },
            remediation="Add `X-Content-Type-Options: nosniff` to all HTTP responses.",
        )
    ]


async def _check_referrer_policy(client: httpx.AsyncClient, url: str) -> list[RawFinding]:
    """Check that ``Referrer-Policy`` header is present.

    Without this header, the browser default policy may leak the full
    referrer URL to third parties.

    Args:
        client: Async HTTP client to use.
        url: Base URL of the target.

    Returns:
        A list with one LOW :class:`~dolphin_pen.modules.base.RawFinding` if
        the header is absent, otherwise an empty list.
    """
    try:
        resp = await client.get(f"{url}/", follow_redirects=True)
    except (httpx.ConnectError, httpx.TimeoutException) as exc:
        log.debug("webapp.referrer_policy.error", url=url, error=str(exc))
        return []

    headers = resp.headers
    rp = headers.get("referrer-policy", "")
    if rp:
        log.debug("webapp.referrer_policy.protected", url=url, policy=rp)
        return []

    log.info("webapp.referrer_policy.detected", url=url)
    return [
        RawFinding(
            module="webapp",
            title="Referrer-Policy header missing",
            severity=Severity.LOW,
            cvss=3.1,
            description=(
                "The Referrer-Policy header is absent.  The browser default policy "
                "may send the full referrer URL to external origins on navigation."
            ),
            evidence={"url": f"{url}/", "referrer_policy": None},
            remediation=(
                "Add `Referrer-Policy: strict-origin-when-cross-origin` (or stricter) "
                "to all HTTP responses."
            ),
        )
    ]


# ---------------------------------------------------------------------------
# ZAP-based active scan
# ---------------------------------------------------------------------------

_ZAP_SEVERITY_MAP: dict[str, tuple[Severity, float]] = {
    "High": (Severity.HIGH, 7.5),
    "Medium": (Severity.MEDIUM, 5.0),
    "Low": (Severity.LOW, 3.0),
    "Informational": (Severity.INFO, 0.0),
}


def _map_zap_alert(alert: dict[str, Any]) -> RawFinding:
    """Convert a single ZAP alert dict into a :class:`~dolphin_pen.modules.base.RawFinding`.

    Args:
        alert: The ZAP alert dictionary as returned by ``zap.core.alerts()``.

    Returns:
        A :class:`~dolphin_pen.modules.base.RawFinding` with mapped severity.
    """
    risk = alert.get("risk", "Informational")
    severity, cvss = _ZAP_SEVERITY_MAP.get(risk, (Severity.INFO, 0.0))

    evidence: dict[str, Any] = {
        "zap_alert_id": alert.get("pluginId"),
        "url": alert.get("url"),
        "param": alert.get("param"),
        "attack": alert.get("attack"),
        "evidence": alert.get("evidence"),
        "owasp": alert.get("tags", {}).get("OWASP_2021_A", ""),
        "cwe_id": alert.get("cweid"),
    }

    return RawFinding(
        module="webapp",
        title=alert.get("name", "ZAP finding"),
        severity=severity,
        cvss=cvss,
        description=alert.get("description", ""),
        evidence=evidence,
        remediation=alert.get("solution", ""),
    )


async def _poll_until_done(
    get_progress: Any,  # callable returning int-like progress (0-100)
    timeout: int,
    label: str,
) -> None:
    """Poll *get_progress* until it returns 100 (or timeout expires).

    Args:
        get_progress: A zero-argument callable returning the current progress
            percentage as an integer (or int-castable value).
        timeout: Maximum seconds to wait.
        label: Label used in log messages (e.g. ``"spider"``).

    Raises:
        asyncio.TimeoutError: If the scan does not complete within *timeout* s.
    """
    async def _poll() -> None:
        while True:
            progress = int(get_progress())
            log.debug(f"webapp.zap.{label}.progress", progress=progress)
            if progress >= 100:
                return
            await asyncio.sleep(_ZAP_POLL_INTERVAL)

    await asyncio.wait_for(asyncio.shield(_poll()), timeout=timeout)


async def _run_zap_scan(target_url: str) -> list[RawFinding]:
    """Run OWASP ZAP spider + active scan against *target_url*.

    Checks ZAP reachability asynchronously via ``httpx``.  ZAP library calls
    are synchronous (the library is sync-only) but are wrapped to avoid
    blocking the event loop in a meaningful way for short operations.

    If ZAP is not reachable or the ``python-owasp-zap-v2.4`` package is not
    installed, returns a single INFO finding explaining why the scan was
    skipped.

    Args:
        target_url: The HTTP URL to spider/scan (e.g. ``http://127.0.0.1:5000``).

    Returns:
        A list of :class:`~dolphin_pen.modules.base.RawFinding` objects; may
        contain only one INFO finding if ZAP is unavailable.
    """
    zap_base = _zap_base_url()

    # --- async reachability check -------------------------------------------
    try:
        async with _throttled_client(timeout=5.0) as client:
            await client.get(f"{zap_base}/JSON/core/view/version/")
    except (httpx.ConnectError, httpx.TimeoutException) as exc:
        log.info("webapp.zap.not_running", zap_base=zap_base, error=str(exc))
        return [
            _make_info_finding(
                "ZAP not running — active scan skipped. Set DOLPHIN_PEN_ZAP env var.",
                (
                    f"ZAP API was not reachable at {zap_base}.  "
                    "Start OWASP ZAP and ensure it is listening, or set "
                    "the DOLPHIN_PEN_ZAP environment variable to the correct base URL."
                ),
            )
        ]

    # --- import ZAP library -------------------------------------------------
    try:
        from zapv2 import ZAPv2
    except ImportError:
        log.warning("webapp.zap.import_error")
        return [
            _make_info_finding(
                "ZAP not running — active scan skipped. Set DOLPHIN_PEN_ZAP env var.",
                "python-owasp-zap-v2.4 is not installed.  "
                "Install it with `pip install python-owasp-zap-v2.4`.",
            )
        ]

    log.info("webapp.zap.scan.started", target=target_url, zap_base=zap_base)
    zap = ZAPv2(proxies={"http": zap_base, "https": zap_base})

    findings: list[RawFinding] = []

    try:
        # Spider
        spider_id = zap.spider.scan(target_url)
        log.debug("webapp.zap.spider.started", scan_id=spider_id, target=target_url)
        await _poll_until_done(
            lambda: zap.spider.status(spider_id),
            timeout=_ZAP_SPIDER_TIMEOUT,
            label="spider",
        )
        log.info("webapp.zap.spider.done", target=target_url)

        # Active scan
        ascan_id = zap.ascan.scan(target_url)
        log.debug("webapp.zap.ascan.started", scan_id=ascan_id, target=target_url)
        await _poll_until_done(
            lambda: zap.ascan.status(ascan_id),
            timeout=_ZAP_ASCAN_TIMEOUT,
            label="ascan",
        )
        log.info("webapp.zap.ascan.done", target=target_url)

        # Collect alerts
        alerts: list[dict[str, Any]] = zap.core.alerts(baseurl=target_url)
        log.info("webapp.zap.alerts", count=len(alerts), target=target_url)
        for alert in alerts:
            findings.append(_map_zap_alert(alert))

    except TimeoutError:
        log.warning("webapp.zap.scan.timeout", target=target_url)
        findings.append(
            _make_info_finding(
                "ZAP scan timed out",
                f"The ZAP scan of {target_url} exceeded the allowed time limit.  "
                "Partial results may be available.",
            )
        )
    except Exception as exc:  # noqa: BLE001
        log.error("webapp.zap.scan.error", target=target_url, error=str(exc))
        findings.append(
            _make_info_finding(
                "ZAP scan error",
                f"An unexpected error occurred during ZAP scan: {exc}",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# WebAppScanner
# ---------------------------------------------------------------------------

class WebAppScanner(Scanner):
    """Web application security scanner combining ZAP and HTTP header checks.

    :py:meth:`discover` performs a lightweight GET to confirm an HTTP service
    is responding.

    :py:meth:`scan` runs three always-on header checks concurrently with an
    optional OWASP ZAP spider + active scan.  ZAP is skipped gracefully when
    not available.
    """

    name = "webapp"
    description = "Web application security scanner (ZAP + header checks)"

    async def discover(self, target: Target) -> list[Service]:
        """Probe *target* with a single GET request to confirm an HTTP service.

        Args:
            target: The host and port to probe (must be localhost per ScopeGuard).

        Returns:
            A list with one :class:`~dolphin_pen.modules.base.Service` if an
            HTTP response was received, otherwise an empty list.
        """
        url = f"http://{target.host}:{target.port}/"
        log.debug("webapp.discover.start", url=url)

        try:
            async with _throttled_client(timeout=_DEFAULT_TIMEOUT) as client:
                resp = await client.get(url, follow_redirects=True)
            log.debug("webapp.discover.ok", url=url, status=resp.status_code)
            return [Service(host=target.host, port=target.port, protocol=Protocol.HTTP)]
        except httpx.ConnectError as exc:
            log.debug("webapp.discover.connect_error", url=url, error=str(exc))
            return []
        except httpx.TimeoutException as exc:
            log.debug("webapp.discover.timeout", url=url, error=str(exc))
            return []

    async def scan(self, service: Service) -> list[RawFinding]:
        """Run all web-app security checks against *service*.

        Executes three header checks and one ZAP scan concurrently via
        :func:`asyncio.gather`.  Individual check failures are captured and
        logged rather than propagated, so the module never crashes the
        orchestrator.

        Args:
            service: The HTTP service to scan (typically from
                :py:meth:`discover`).

        Returns:
            A (possibly empty) list of :class:`~dolphin_pen.modules.base.RawFinding`
            objects.
        """
        url = _target_url(service)
        log.info("webapp.scan.started", url=url)

        async with _throttled_client(timeout=_DEFAULT_TIMEOUT) as client:
            results = await asyncio.gather(
                _check_clickjacking(client, url),
                _check_mime_sniffing(client, url),
                _check_referrer_policy(client, url),
                _run_zap_scan(url),
                return_exceptions=True,
            )

        findings: list[RawFinding] = []
        labels = ("clickjacking", "mime_sniffing", "referrer_policy", "zap")
        for label, result in zip(labels, results, strict=False):
            if isinstance(result, BaseException):
                log.warning(
                    "webapp.check.exception",
                    check=label,
                    error=str(result),
                )
                findings.append(
                    _make_info_finding(
                        f"webapp check '{label}' raised an unexpected error",
                        str(result),
                    )
                )
            else:
                findings.extend(result)

        log.info("webapp.scan.finished", url=url, finding_count=len(findings))
        return findings
