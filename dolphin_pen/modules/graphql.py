"""GraphQL endpoint security scanner."""

from __future__ import annotations

import asyncio
import json
import time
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

__all__ = ["GraphQLScanner"]

log = structlog.get_logger(__name__)


def _throttled_client(**kwargs: Any) -> httpx.AsyncClient:
    """Build an ``AsyncClient`` that respects the active scan rate limiter."""
    return httpx.AsyncClient(event_hooks=request_event_hooks(), **kwargs)

_INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    types { name kind }
  }
}
""".strip()

_FIELD_SUGGESTION_QUERY = "{ usr { id } }"

_DEPTH_DOS_QUERY = (
    "{ a { a { a { a { a { a { a { a { a { a { a { a { a { a { a { id } } } } } } } } } } } } } } } }"
)

_MUTATION_QUERIES = [
    'mutation { createUser(username: "probe_test", password: "probe_test") { id } }',
    "mutation { deleteUser(id: 999999) { id } }",
]


class GraphQLScanner(Scanner):
    """GraphQL endpoint security scanner.

    Discovers GraphQL endpoints on a target and checks for common
    misconfigurations: introspection enabled, field suggestion leaks,
    query depth DoS, batching abuse, and unauthenticated mutations.
    """

    name = "graphql"
    description = "GraphQL endpoint security scanner"

    COMMON_PATHS: list[str] = ["/graphql", "/api/graphql", "/query", "/gql"]

    async def discover(self, target: Target) -> list[Service]:
        """Probe common GraphQL paths on *target* and return discovered services.

        Sends a minimal ``{__typename}`` query to each candidate path.
        A 200 response whose body contains ``"data"`` or ``"errors"`` is
        treated as a live GraphQL endpoint.

        Args:
            target: The host and port to probe.

        Returns:
            A list of :class:`Service` objects, one per confirmed endpoint.
        """
        services: list[Service] = []
        base_url = f"http://{target.host}:{target.port}"
        payload = json.dumps({"query": "{__typename}"})

        async with _throttled_client(timeout=15.0) as client:
            for path in self.COMMON_PATHS:
                url = f"{base_url}{path}"
                try:
                    resp = await client.post(
                        url,
                        content=payload,
                        headers={"Content-Type": "application/json"},
                    )
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    log.debug(
                        "graphql.discover.skip",
                        url=url,
                        reason=str(exc),
                    )
                    continue

                if resp.status_code == 200:
                    try:
                        body = resp.text
                    except Exception:
                        body = ""
                    if "data" in body or "errors" in body:
                        log.info("graphql.discover.found", url=url)
                        services.append(
                            Service(
                                host=target.host,
                                port=target.port,
                                protocol=Protocol.HTTP,
                                banner=f"GraphQL at {path}",
                                version="",
                            )
                        )

        return services

    async def scan(self, service: Service) -> list[RawFinding]:
        """Run all security checks against *service* concurrently.

        Executes the five check methods via :func:`asyncio.gather` with
        ``return_exceptions=True`` so that a single failing check never
        aborts the rest.

        Args:
            service: The GraphQL service to scan.

        Returns:
            A flat list of all :class:`RawFinding` objects produced by the
            individual checks.
        """
        async with _throttled_client(timeout=15.0) as client:
            results = await asyncio.gather(
                self._check_introspection(client, service),
                self._check_field_suggestions(client, service),
                self._check_depth_dos(client, service),
                self._check_batching(client, service),
                self._check_mutation_auth(client, service),
                return_exceptions=True,
            )

        findings: list[RawFinding] = []
        for result in results:
            if isinstance(result, BaseException):
                log.warning(
                    "graphql.check.error",
                    service=f"{service.host}:{service.port}",
                    error=str(result),
                )
            elif result is not None:
                findings.extend(result)

        return findings

    # ------------------------------------------------------------------
    # Private check methods
    # ------------------------------------------------------------------

    def _endpoint_url(self, service: Service) -> str:
        """Return the GraphQL endpoint URL derived from *service*.

        Extracts the path from ``service.banner`` if it was set by
        :py:meth:`discover`, falling back to ``/graphql``.
        """
        # banner is "GraphQL at /path" when set by discover()
        if service.banner.startswith("GraphQL at "):
            path = service.banner[len("GraphQL at "):]
        else:
            path = "/graphql"
        return f"http://{service.host}:{service.port}{path}"

    async def _post_graphql(
        self,
        client: httpx.AsyncClient,
        url: str,
        body: Any,
    ) -> httpx.Response:
        """POST *body* as JSON to *url* and return the raw response."""
        return await client.post(
            url,
            content=json.dumps(body),
            headers={"Content-Type": "application/json"},
        )

    async def _check_introspection(
        self, client: httpx.AsyncClient, service: Service
    ) -> list[RawFinding]:
        """Check whether GraphQL introspection is enabled.

        Sends the full ``IntrospectionQuery``.  A response whose ``data``
        key contains ``__schema`` indicates introspection is active.

        Returns:
            A single HIGH finding if introspection is enabled, else ``[]``.
        """
        url = self._endpoint_url(service)
        try:
            resp = await self._post_graphql(
                client, url, {"query": _INTROSPECTION_QUERY}
            )
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            log.debug("graphql._check_introspection.skip", url=url, reason=str(exc))
            return []

        if resp.status_code != 200:
            return []

        try:
            data: dict[str, Any] = resp.json()
        except Exception:
            return []

        if "__schema" not in data.get("data", {}):
            return []

        schema_summary = data["data"]["__schema"]
        return [
            RawFinding(
                module=self.name,
                title="GraphQL introspection enabled",
                severity=Severity.HIGH,
                cvss=7.5,
                description=(
                    "The GraphQL endpoint exposes its full schema via the "
                    "introspection API.  Attackers can enumerate all types, "
                    "fields, and mutations without authentication."
                ),
                evidence={"schema_summary": schema_summary},
                remediation=(
                    "Disable introspection in production.  Most GraphQL "
                    "servers expose an option such as `introspection: false`."
                ),
            )
        ]

    async def _check_field_suggestions(
        self, client: httpx.AsyncClient, service: Service
    ) -> list[RawFinding]:
        """Check whether field suggestions leak schema information.

        Sends a deliberately misspelled query.  If the error message
        contains ``"Did you mean"`` the server is disclosing field names
        even when introspection is disabled.

        Returns:
            A single MEDIUM finding if suggestions are present, else ``[]``.
        """
        url = self._endpoint_url(service)
        try:
            resp = await self._post_graphql(
                client, url, {"query": _FIELD_SUGGESTION_QUERY}
            )
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            log.debug(
                "graphql._check_field_suggestions.skip", url=url, reason=str(exc)
            )
            return []

        try:
            body: dict[str, Any] = resp.json()
        except Exception:
            return []

        errors: list[Any] = body.get("errors", [])
        for err in errors:
            msg = err.get("message", "") if isinstance(err, dict) else str(err)
            if "Did you mean" in msg:
                return [
                    RawFinding(
                        module=self.name,
                        title="GraphQL field suggestion leak",
                        severity=Severity.MEDIUM,
                        cvss=5.3,
                        description=(
                            "The GraphQL server returns 'Did you mean …' hints "
                            "in error messages, disclosing valid field names "
                            "without requiring introspection access."
                        ),
                        evidence={"error_message": msg},
                        remediation=(
                            "Disable query suggestions / field hints in the "
                            "GraphQL server configuration."
                        ),
                    )
                ]

        return []

    async def _check_depth_dos(
        self, client: httpx.AsyncClient, service: Service
    ) -> list[RawFinding]:
        """Check whether deeply nested queries are accepted without a depth limit.

        Sends a 15-level nested query and measures response time.  If the
        server responds with 200 and no depth-limit error, a depth DoS
        attack is possible.

        Returns:
            A single MEDIUM finding if no depth limit is enforced, else ``[]``.
        """
        url = self._endpoint_url(service)
        try:
            t0 = time.monotonic()
            resp = await self._post_graphql(
                client, url, {"query": _DEPTH_DOS_QUERY}
            )
            elapsed = time.monotonic() - t0
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            log.debug("graphql._check_depth_dos.skip", url=url, reason=str(exc))
            return []

        if resp.status_code != 200:
            return []

        try:
            body: dict[str, Any] = resp.json()
        except Exception:
            return []

        # If the server returned an error mentioning depth, it IS protected.
        errors: list[Any] = body.get("errors", [])
        for err in errors:
            msg = err.get("message", "") if isinstance(err, dict) else str(err)
            if "depth" in msg.lower():
                return []

        return [
            RawFinding(
                module=self.name,
                title="GraphQL no query depth limit",
                severity=Severity.MEDIUM,
                cvss=5.3,
                description=(
                    "The GraphQL endpoint accepted a 15-level nested query "
                    "without rejecting it.  An attacker can craft deeply "
                    "nested queries that exhaust server resources."
                ),
                evidence={"response_time_seconds": round(elapsed, 3)},
                remediation=(
                    "Configure a maximum query depth (e.g. depth-limit=5) in "
                    "your GraphQL server or via a validation rule."
                ),
            )
        ]

    async def _check_batching(
        self, client: httpx.AsyncClient, service: Service
    ) -> list[RawFinding]:
        """Check whether query batching can be abused for amplification.

        Sends an array of 50 identical ``{__typename}`` queries.  If the
        server responds with a 200 containing an array of 50 results,
        batching is enabled and can be used to amplify rate-limited
        endpoints.

        Returns:
            A single MEDIUM finding if batching is unrestricted, else ``[]``.
        """
        url = self._endpoint_url(service)
        batch: list[dict[str, str]] = [{"query": "{__typename}"}] * 50
        try:
            resp = await self._post_graphql(client, url, batch)
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            log.debug("graphql._check_batching.skip", url=url, reason=str(exc))
            return []

        if resp.status_code != 200:
            return []

        try:
            body = resp.json()
        except Exception:
            return []

        if isinstance(body, list) and len(body) == 50:
            return [
                RawFinding(
                    module=self.name,
                    title="GraphQL batching abuse enabled",
                    severity=Severity.MEDIUM,
                    cvss=5.3,
                    description=(
                        "The GraphQL endpoint accepted a batch of 50 queries "
                        "in a single request.  Batching can be used to bypass "
                        "per-request rate limits and amplify API calls."
                    ),
                    evidence={"batch_size_accepted": 50},
                    remediation=(
                        "Disable or limit query batching.  Set a maximum batch "
                        "size (e.g. 10) or require explicit opt-in per client."
                    ),
                )
            ]

        return []

    async def _check_mutation_auth(
        self, client: httpx.AsyncClient, service: Service
    ) -> list[RawFinding]:
        """Check whether mutations are accepted without authentication.

        Attempts common write mutations.  If any mutation returns 200
        without an ``errors`` key the endpoint accepts unauthenticated
        writes.

        Returns:
            A single HIGH finding if an unauthenticated mutation succeeds,
            else ``[]``.
        """
        url = self._endpoint_url(service)
        for query in _MUTATION_QUERIES:
            try:
                resp = await self._post_graphql(client, url, {"query": query})
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                log.debug(
                    "graphql._check_mutation_auth.skip", url=url, reason=str(exc)
                )
                continue

            if resp.status_code != 200:
                continue

            try:
                body: dict[str, Any] = resp.json()
            except Exception:
                continue

            if "errors" not in body:
                return [
                    RawFinding(
                        module=self.name,
                        title="Unauthenticated mutation accepted",
                        severity=Severity.HIGH,
                        cvss=8.1,
                        description=(
                            "The GraphQL endpoint accepted a write mutation "
                            "without requiring authentication.  Attackers can "
                            "create or delete records without credentials."
                        ),
                        evidence={"accepted_mutation": query, "response": body},
                        remediation=(
                            "Require authentication for all mutation resolvers. "
                            "Apply an @auth directive or middleware that checks "
                            "for a valid session / JWT before executing writes."
                        ),
                    )
                ]

        return []
