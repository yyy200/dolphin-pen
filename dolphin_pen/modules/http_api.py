"""HTTP/REST API security scanner module."""

from __future__ import annotations

import asyncio
import json
import shutil
from typing import Any

import httpx
import structlog

from dolphin_pen.modules.base import (
    Protocol,
    RawFinding,
    Scanner,
    Service,
    Severity,
    Target,
)

__all__ = ["HttpApiScanner"]

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Subprocess helpers (SKILLS.md pattern)
# ---------------------------------------------------------------------------


async def run_tool(args: list[str], timeout: int = 60) -> tuple[int, str, str]:
    """Run an external tool as a subprocess.

    Args:
        args: Command and arguments to execute.
        timeout: Maximum seconds to wait before killing the process.

    Returns:
        A tuple of ``(returncode, stdout, stderr)``.

    Raises:
        asyncio.TimeoutError: When the process exceeds *timeout* seconds.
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
    """Return ``True`` if *name* is found on ``$PATH``."""
    return shutil.which(name) is not None


# ---------------------------------------------------------------------------
# CVSS defaults per severity
# ---------------------------------------------------------------------------

_CVSS: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}

MODULE_NAME = "http"


def _finding(
    title: str,
    severity: Severity,
    description: str = "",
    evidence: dict[str, Any] | None = None,
    remediation: str = "",
    cvss: float | None = None,
) -> RawFinding:
    """Construct a :class:`RawFinding` with defaults filled in."""
    return RawFinding(
        module=MODULE_NAME,
        title=title,
        severity=severity,
        cvss=cvss if cvss is not None else _CVSS[severity],
        description=description,
        evidence=evidence or {},
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class HttpApiScanner(Scanner):
    """HTTP/REST API security scanner.

    Probes an HTTP or HTTPS service for common REST API vulnerabilities
    including exposed specs, missing auth, insecure CORS configuration,
    absent rate limiting, mass assignment, IDOR, missing security headers,
    and (optionally) nuclei CVE checks.
    """

    name = "http"
    description = "HTTP/REST API security scanner"

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def discover(self, target: Target) -> list[Service]:
        """Probe *target* for HTTP and HTTPS services.

        Sends a single GET ``/`` probe on both schemes.  Any response —
        regardless of status code — counts as "open".  Network-level
        errors (connection refused, timeout) are caught and cause the
        scheme to be skipped.

        Args:
            target: Host and port to probe.

        Returns:
            A list of :class:`Service` objects (0, 1 or 2 entries).
        """
        services: list[Service] = []
        probes: list[tuple[str, Protocol]] = [
            (f"http://{target.host}:{target.port}/", Protocol.HTTP),
            (f"https://{target.host}:{target.port}/", Protocol.HTTPS),
        ]
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=True,
            verify=False,  # self-signed certs on localhost are common
        ) as client:
            for url, protocol in probes:
                try:
                    resp = await client.get(url)
                    log.debug(
                        "http.discover.probe",
                        url=url,
                        status=resp.status_code,
                    )
                    services.append(
                        Service(
                            host=target.host,
                            port=target.port,
                            protocol=protocol,
                            banner=resp.headers.get("server", ""),
                        )
                    )
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    log.debug(
                        "http.discover.unreachable",
                        url=url,
                        reason=str(exc),
                    )
        return services

    async def scan(self, service: Service) -> list[RawFinding]:
        """Run all HTTP security checks against *service* concurrently.

        Each check runs in its own coroutine via :func:`asyncio.gather`.
        Exceptions from individual checks are caught and logged — they
        never crash the whole scan.

        Args:
            service: The HTTP/HTTPS service to scan.

        Returns:
            A flat list of all :class:`RawFinding` objects produced.
        """
        base_url = f"{service.protocol.value}://{service.host}:{service.port}"
        log.info("http.scan.start", base_url=base_url)

        check_coros = [
            self._check_openapi(base_url),
            self._check_auth_headers(base_url),
            self._check_cors(base_url),
            self._check_rate_limit(base_url),
            self._check_mass_assignment(base_url),
            self._check_idor(base_url),
            self._check_security_headers(base_url, service),
            self._check_nuclei(base_url),
        ]

        results = await asyncio.gather(*check_coros, return_exceptions=True)

        findings: list[RawFinding] = []
        for result in results:
            if isinstance(result, Exception):
                log.warning(
                    "http.scan.check_error",
                    error=str(result),
                    exc_type=type(result).__name__,
                )
            elif isinstance(result, list):
                findings.extend(result)

        log.info(
            "http.scan.done",
            base_url=base_url,
            finding_count=len(findings),
        )
        return findings

    # ------------------------------------------------------------------
    # Private checks
    # ------------------------------------------------------------------

    async def _check_openapi(self, base_url: str) -> list[RawFinding]:
        """Check for publicly exposed OpenAPI / Swagger specs.

        Probes known spec and docs paths.  Any 200 response is reported
        as a MEDIUM finding (information disclosure).

        Args:
            base_url: Scheme + host + port prefix, no trailing slash.

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        paths = [
            "/openapi.json",
            "/docs",
            "/swagger.json",
            "/api/docs",
            "/v1/openapi.json",
        ]
        findings: list[RawFinding] = []
        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            for path in paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.get(url)
                    if resp.status_code == 200:
                        log.info("http.openapi_exposed", url=url)
                        findings.append(
                            _finding(
                                title="OpenAPI spec exposed",
                                severity=Severity.MEDIUM,
                                description=(
                                    "An OpenAPI/Swagger specification is publicly accessible. "
                                    "This discloses the full API surface to unauthenticated callers."
                                ),
                                evidence={"url": url, "status": resp.status_code},
                                remediation=(
                                    "Restrict access to API documentation endpoints in production. "
                                    "Consider requiring authentication or IP allowlisting."
                                ),
                            )
                        )
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    log.debug("http._check_openapi.skip", url=url, reason=str(exc))
        return findings

    async def _check_auth_headers(self, base_url: str) -> list[RawFinding]:
        """Check for unauthenticated access to sensitive endpoints.

        Sends unauthenticated GET requests to common admin/user paths.
        A 200 response with no authorization challenge is reported as HIGH.
        If a JWT token is found in the response, tests whether the server
        accepts ``alg: none`` (CRITICAL).

        Args:
            base_url: Scheme + host + port prefix.

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        paths = ["/api/users", "/users", "/admin", "/api/admin"]
        findings: list[RawFinding] = []
        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            for path in paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.get(url)
                    if resp.status_code == 200:
                        log.info(
                            "http.unauth_endpoint",
                            url=url,
                            status=resp.status_code,
                        )
                        findings.append(
                            _finding(
                                title=f"Unauthenticated endpoint: {path}",
                                severity=Severity.HIGH,
                                description=(
                                    f"The endpoint {path!r} responded with 200 OK to an "
                                    "unauthenticated request.  No Authorization header was required."
                                ),
                                evidence={
                                    "url": url,
                                    "status": resp.status_code,
                                    "response_preview": resp.text[:200],
                                },
                                remediation=(
                                    "Require authentication (e.g. Bearer token) on all sensitive endpoints. "
                                    "Return 401 for unauthenticated requests."
                                ),
                            )
                        )
                        # Check for JWT in response cookies / headers
                        jwt_token = _extract_jwt(resp)
                        if jwt_token:
                            none_findings = await self._check_jwt_none_alg(
                                client, url, jwt_token
                            )
                            findings.extend(none_findings)
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    log.debug(
                        "http._check_auth_headers.skip", url=url, reason=str(exc)
                    )
        return findings

    async def _check_jwt_none_alg(
        self,
        client: httpx.AsyncClient,
        url: str,
        token: str,
    ) -> list[RawFinding]:
        """Test whether the server accepts a JWT signed with ``alg: none``.

        Constructs a forged token with the ``none`` algorithm (no signature)
        and replays the request.  A 200 response indicates the server does
        not validate the signature algorithm.

        Args:
            client: Existing async HTTP client to reuse.
            url: URL that originally returned the JWT.
            token: The original JWT as a base64url string.

        Returns:
            One CRITICAL finding if the none-alg is accepted, else empty.
        """
        import base64

        try:
            parts = token.split(".")
            if len(parts) != 3:
                return []
            # Build a none-alg header
            header_bytes = base64.urlsafe_b64decode(
                parts[0] + "=" * (-len(parts[0]) % 4)
            )
            header = json.loads(header_bytes)
            header["alg"] = "none"
            new_header = (
                base64.urlsafe_b64encode(json.dumps(header).encode())
                .rstrip(b"=")
                .decode()
            )
            # Keep original payload, empty signature
            forged_token = f"{new_header}.{parts[1]}."
            resp = await client.get(
                url, headers={"Authorization": f"Bearer {forged_token}"}
            )
            if resp.status_code == 200:
                log.warning("http.jwt_none_alg_accepted", url=url)
                return [
                    _finding(
                        title="JWT none-algorithm accepted",
                        severity=Severity.CRITICAL,
                        cvss=9.8,
                        description=(
                            "The server accepted a JWT token with alg:none (unsigned). "
                            "An attacker can forge arbitrary tokens without knowing the secret."
                        ),
                        evidence={"url": url, "forged_token_header": new_header},
                        remediation=(
                            "Explicitly reject tokens with alg:none in your JWT validation library. "
                            "Pin the expected algorithm server-side and never accept the algorithm "
                            "value from the token itself."
                        ),
                    )
                ]
        except Exception as exc:  # noqa: BLE001
            log.debug("http._check_jwt_none_alg.error", error=str(exc))
        return []

    async def _check_cors(self, base_url: str) -> list[RawFinding]:
        """Check for insecure CORS configurations.

        Sends OPTIONS preflight requests with three crafted ``Origin``
        values (null, a random evil domain, and a credentials flag) and
        inspects the ``Access-Control-*`` response headers.

        Args:
            base_url: Scheme + host + port prefix.

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        url = f"{base_url}/"
        findings: list[RawFinding] = []
        headers_base = {
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization",
        }

        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            # --- wildcard with credentials ---
            try:
                resp = await client.options(
                    url,
                    headers={**headers_base, "Origin": "https://evil.com"},
                )
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "false")
                if acao == "*" and acac.lower() == "true":
                    log.warning("http.cors_wildcard_credentials", url=url)
                    findings.append(
                        _finding(
                            title="CORS wildcard with credentials",
                            severity=Severity.HIGH,
                            description=(
                                "The response sets Access-Control-Allow-Origin: * alongside "
                                "Access-Control-Allow-Credentials: true.  Most browsers block this "
                                "combination, but some runtimes may allow cross-origin credential leakage."
                            ),
                            evidence={
                                "url": url,
                                "Access-Control-Allow-Origin": acao,
                                "Access-Control-Allow-Credentials": acac,
                            },
                            remediation=(
                                "Never combine a wildcard ACAO with ACAC: true. "
                                "Specify an explicit allowlist of trusted origins instead."
                            ),
                        )
                    )
                elif acao == "https://evil.com":
                    log.warning("http.cors_origin_reflection", url=url)
                    findings.append(
                        _finding(
                            title="CORS origin reflection",
                            severity=Severity.MEDIUM,
                            description=(
                                "The server reflects the request Origin verbatim in "
                                "Access-Control-Allow-Origin, effectively allowing any origin."
                            ),
                            evidence={
                                "url": url,
                                "reflected_origin": acao,
                                "request_origin": "https://evil.com",
                            },
                            remediation=(
                                "Maintain a static allowlist of trusted origins. "
                                "Do not echo back the request Origin header."
                            ),
                        )
                    )
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log.debug(
                    "http._check_cors.evil_origin.skip", url=url, reason=str(exc)
                )

            # --- null origin ---
            try:
                resp = await client.options(
                    url,
                    headers={**headers_base, "Origin": "null"},
                )
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                if acao == "null":
                    log.warning("http.cors_null_origin", url=url)
                    findings.append(
                        _finding(
                            title="CORS null origin accepted",
                            severity=Severity.MEDIUM,
                            description=(
                                "The server sets Access-Control-Allow-Origin: null, which can be "
                                "exploited by sandboxed iframes or locally-loaded HTML files."
                            ),
                            evidence={"url": url, "Access-Control-Allow-Origin": acao},
                            remediation=(
                                "Do not allow the null origin.  Use an explicit origin allowlist."
                            ),
                        )
                    )
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log.debug(
                    "http._check_cors.null_origin.skip", url=url, reason=str(exc)
                )

        return findings

    async def _check_rate_limit(self, base_url: str) -> list[RawFinding]:
        """Check whether the server applies rate limiting.

        Sends 20 rapid GET requests; if none result in a 429 response the
        endpoint is considered unprotected.

        Args:
            base_url: Scheme + host + port prefix.

        Returns:
            Zero or one :class:`RawFinding`.
        """
        # Prefer /api/users, fall back to /
        for probe_path in ("/api/users", "/"):
            url = f"{base_url}{probe_path}"
            got_429 = False
            try:
                async with httpx.AsyncClient(
                    timeout=10.0, follow_redirects=True, verify=False
                ) as client:
                    responses = await asyncio.gather(
                        *[client.get(url) for _ in range(20)],
                        return_exceptions=True,
                    )
                for resp in responses:
                    if isinstance(resp, BaseException):
                        continue
                    if resp.status_code == 429:
                        got_429 = True
                        break
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log.debug(
                    "http._check_rate_limit.skip", url=url, reason=str(exc)
                )
                continue

            if not got_429:
                log.info("http.no_rate_limiting", url=url)
                return [
                    _finding(
                        title="No rate limiting detected",
                        severity=Severity.MEDIUM,
                        description=(
                            f"Twenty rapid requests to {url!r} returned no 429 Too Many Requests "
                            "response.  The endpoint may be vulnerable to brute-force or DoS attacks."
                        ),
                        evidence={"url": url, "requests_sent": 20, "got_429": False},
                        remediation=(
                            "Implement request rate limiting (e.g. token-bucket or sliding window) "
                            "on authentication and high-value endpoints."
                        ),
                    )
                ]
            # If we got 429 on the first path, no need to check the fallback
            return []

        return []

    async def _check_mass_assignment(self, base_url: str) -> list[RawFinding]:
        """Check for mass-assignment vulnerabilities.

        POSTs a payload containing privileged fields (``role``, ``is_admin``)
        to discovered endpoints.  If the server reflects those fields in a
        200 response the endpoint is flagged.

        Args:
            base_url: Scheme + host + port prefix.

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        probe_paths = ["/api/items", "/api/users", "/users"]
        payload = {"id": 1, "role": "admin", "is_admin": True}
        findings: list[RawFinding] = []

        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            for path in probe_paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        try:
                            body = resp.json()
                        except Exception:  # noqa: BLE001
                            body = resp.text
                        body_str = json.dumps(body) if isinstance(body, dict) else str(body)
                        # Check if privileged fields appear in response
                        if any(
                            field in body_str
                            for field in ("is_admin", '"role": "admin"', "'role': 'admin'", '"role":"admin"')
                        ):
                            log.warning("http.mass_assignment", url=url)
                            findings.append(
                                _finding(
                                    title="Mass assignment vulnerability",
                                    severity=Severity.MEDIUM,
                                    description=(
                                        f"The endpoint {path!r} accepted and reflected privileged fields "
                                        "(role, is_admin) from the request body."
                                    ),
                                    evidence={
                                        "url": url,
                                        "payload": payload,
                                        "response_preview": body_str[:300],
                                    },
                                    remediation=(
                                        "Use an explicit allowlist (DTO / schema) for accepted input fields. "
                                        "Never pass raw request bodies to ORM create/update methods."
                                    ),
                                )
                            )
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    log.debug(
                        "http._check_mass_assignment.skip", url=url, reason=str(exc)
                    )
        return findings

    async def _check_idor(self, base_url: str) -> list[RawFinding]:
        """Check for Insecure Direct Object Reference (IDOR) vulnerabilities.

        Fetches resource ID 1 as a baseline, then tries IDs 2, 3, 0, -1.
        If a different 200 response body is returned the endpoint leaks
        cross-user data.

        Args:
            base_url: Scheme + host + port prefix.

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        idor_paths = ["/api/users/{id}", "/api/items/{id}"]
        probe_ids = [2, 3, 0, -1]
        findings: list[RawFinding] = []

        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            for path_template in idor_paths:
                base_path = path_template.replace("{id}", "1")
                base_url_path = f"{base_url}{base_path}"
                try:
                    baseline_resp = await client.get(base_url_path)
                    if baseline_resp.status_code != 200:
                        continue
                    baseline_body = baseline_resp.text
                except (httpx.ConnectError, httpx.TimeoutException):
                    continue

                for probe_id in probe_ids:
                    probe_path = path_template.replace("{id}", str(probe_id))
                    url = f"{base_url}{probe_path}"
                    try:
                        resp = await client.get(url)
                        if resp.status_code == 200 and resp.text != baseline_body:
                            log.warning(
                                "http.idor_detected",
                                url=url,
                                probe_id=probe_id,
                            )
                            findings.append(
                                _finding(
                                    title=f"IDOR: {probe_path}",
                                    severity=Severity.HIGH,
                                    description=(
                                        f"Accessing {probe_path!r} returned a different 200 response than "
                                        "the baseline resource without any authorization checks."
                                    ),
                                    evidence={
                                        "url": url,
                                        "probe_id": probe_id,
                                        "baseline_url": base_url_path,
                                        "response_preview": resp.text[:200],
                                    },
                                    remediation=(
                                        "Implement object-level authorization checks. Verify that the "
                                        "authenticated user owns or has permission to access the requested resource."
                                    ),
                                )
                            )
                    except (httpx.ConnectError, httpx.TimeoutException) as exc:
                        log.debug(
                            "http._check_idor.skip", url=url, reason=str(exc)
                        )
        return findings

    async def _check_security_headers(
        self, base_url: str, service: Service
    ) -> list[RawFinding]:
        """Check for missing HTTP security response headers.

        Issues a single GET ``/`` and inspects the response headers.
        One finding is generated per missing header.

        Args:
            base_url: Scheme + host + port prefix.
            service: The service being scanned (used to determine HTTPS).

        Returns:
            Zero or more :class:`RawFinding` objects.
        """
        url = f"{base_url}/"
        findings: list[RawFinding] = []

        async with httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, verify=False
        ) as client:
            try:
                resp = await client.get(url)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log.debug(
                    "http._check_security_headers.skip", url=url, reason=str(exc)
                )
                return []

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        checks: list[tuple[str, str, Severity, str]] = [
            (
                "content-security-policy",
                "Missing Content-Security-Policy header",
                Severity.MEDIUM,
                "Add a Content-Security-Policy header to mitigate XSS attacks.",
            ),
            (
                "x-frame-options",
                "Missing X-Frame-Options",
                Severity.LOW,
                "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
            ),
            (
                "x-content-type-options",
                "Missing X-Content-Type-Options",
                Severity.LOW,
                "Add X-Content-Type-Options: nosniff to prevent MIME-sniffing attacks.",
            ),
        ]

        # HSTS only applies to HTTPS
        if service.protocol == Protocol.HTTPS:
            checks.append(
                (
                    "strict-transport-security",
                    "Missing Strict-Transport-Security header",
                    Severity.LOW,
                    "Add Strict-Transport-Security to enforce HTTPS on repeat visits.",
                )
            )

        for header_name, title, severity, remediation in checks:
            if header_name not in headers_lower:
                log.info(
                    "http.missing_security_header",
                    header=header_name,
                    url=url,
                )
                findings.append(
                    _finding(
                        title=title,
                        severity=severity,
                        description=(
                            f"The response from {url!r} is missing the "
                            f"{header_name!r} header."
                        ),
                        evidence={
                            "url": url,
                            "missing_header": header_name,
                            "present_headers": list(headers_lower.keys()),
                        },
                        remediation=remediation,
                    )
                )

        return findings

    async def _check_nuclei(self, base_url: str) -> list[RawFinding]:
        """Run nuclei CVE checks against the target if nuclei is installed.

        If the ``nuclei`` binary is not found on ``$PATH`` an INFO finding
        is returned and the check is silently skipped.

        Args:
            base_url: Full base URL to pass to nuclei.

        Returns:
            Zero or more :class:`RawFinding` objects, including an INFO
            finding when nuclei is not installed.
        """
        if not tool_available("nuclei"):
            log.info("http.nuclei_not_installed", base_url=base_url)
            return [
                _finding(
                    title="nuclei not installed, CVE checks skipped",
                    severity=Severity.INFO,
                    description=(
                        "The nuclei scanner was not found on $PATH.  "
                        "Install nuclei to enable automated CVE and template-based checks."
                    ),
                    remediation="Install nuclei: https://nuclei.projectdiscovery.io/",
                )
            ]

        findings: list[RawFinding] = []
        try:
            returncode, stdout, stderr = await run_tool(
                ["nuclei", "-u", base_url, "-json", "-silent"],
                timeout=60,
            )
            log.info(
                "http.nuclei_completed",
                base_url=base_url,
                returncode=returncode,
            )
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    severity_raw = data.get("info", {}).get("severity", "info").upper()
                    try:
                        severity = Severity(severity_raw)
                    except ValueError:
                        severity = Severity.INFO
                    findings.append(
                        _finding(
                            title=data.get("info", {}).get("name", "nuclei finding"),
                            severity=severity,
                            description=data.get("info", {}).get("description", ""),
                            evidence={"nuclei_raw": data},
                            remediation=data.get("info", {}).get("remediation", ""),
                        )
                    )
                except json.JSONDecodeError as exc:
                    log.debug("http.nuclei_parse_error", line=line, error=str(exc))
        except TimeoutError:
            log.warning("http.nuclei_timeout", base_url=base_url)
        except Exception as exc:  # noqa: BLE001
            log.warning("http.nuclei_error", error=str(exc))

        return findings


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _extract_jwt(resp: httpx.Response) -> str | None:
    """Extract a JWT token from response headers or cookies.

    Looks in ``Authorization``, ``X-Auth-Token`` headers and all cookies.

    Args:
        resp: The HTTP response to inspect.

    Returns:
        The raw JWT string if found, else ``None``.
    """
    # Check Authorization header on the response (non-standard but seen in practice)
    auth = str(resp.headers.get("authorization", ""))
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if _looks_like_jwt(token):
            return token

    # Check custom header
    x_auth = str(resp.headers.get("x-auth-token", ""))
    if _looks_like_jwt(x_auth):
        return x_auth

    # Check cookies
    for cookie_value in resp.cookies.values():
        if _looks_like_jwt(cookie_value):
            return cookie_value

    return None


def _looks_like_jwt(value: str) -> bool:
    """Return ``True`` if *value* looks like a three-part JWT string.

    The third segment (signature) may be empty for ``alg: none`` tokens.

    Args:
        value: String to test.

    Returns:
        ``True`` if the string contains exactly two dots and at least the
        header and payload segments are non-empty.
    """
    parts = value.split(".")
    # Header and payload must be non-empty; signature may be empty (alg:none)
    return len(parts) == 3 and bool(parts[0]) and bool(parts[1])
