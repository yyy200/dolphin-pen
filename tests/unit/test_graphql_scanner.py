"""Unit tests for dolphin_pen/modules/graphql.py."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from dolphin_pen.modules.base import Protocol, Service, Severity, Target
from dolphin_pen.modules.graphql import GraphQLScanner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_response(status_code: int, body: Any) -> httpx.Response:
    """Return a fake :class:`httpx.Response` with a JSON body."""
    content = json.dumps(body).encode()
    resp = httpx.Response(status_code, content=content)
    return resp


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def graphql_service() -> Service:
    """A Service pointing at a local GraphQL endpoint."""
    return Service(
        host="127.0.0.1",
        port=4000,
        protocol=Protocol.HTTP,
        banner="GraphQL at /graphql",
    )


@pytest.fixture
def scanner() -> GraphQLScanner:
    """A fresh :class:`GraphQLScanner` instance."""
    return GraphQLScanner()


# ---------------------------------------------------------------------------
# discover()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_graphql_endpoint(mocker: Any, scanner: GraphQLScanner) -> None:
    """discover() returns a Service when a path responds with GraphQL data."""
    mock_post = AsyncMock(
        return_value=_make_response(200, {"data": {"__typename": "Query"}})
    )
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    target = Target(host="127.0.0.1", port=4000)
    services = await scanner.discover(target)

    assert len(services) >= 1
    assert any("graphql" in s.banner.lower() for s in services)


@pytest.mark.asyncio
async def test_discover_not_found(mocker: Any, scanner: GraphQLScanner) -> None:
    """discover() returns an empty list when all paths return 404."""
    mock_post = AsyncMock(return_value=_make_response(404, {"error": "not found"}))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    target = Target(host="127.0.0.1", port=4000)
    services = await scanner.discover(target)

    assert services == []


@pytest.mark.asyncio
async def test_discover_connect_error_handled(
    mocker: Any, scanner: GraphQLScanner
) -> None:
    """discover() swallows ConnectError and returns an empty list."""
    mock_post = AsyncMock(side_effect=httpx.ConnectError("refused"))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    target = Target(host="127.0.0.1", port=4000)
    services = await scanner.discover(target)
    assert services == []


# ---------------------------------------------------------------------------
# scan() — _check_introspection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_introspection_enabled(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() reports a HIGH finding when introspection is enabled."""
    introspection_body = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [{"name": "Query", "kind": "OBJECT"}],
            }
        }
    }
    mock_post = AsyncMock(return_value=_make_response(200, introspection_body))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)

    introspection_findings = [
        f for f in findings if "introspection" in f.title.lower()
    ]
    assert introspection_findings, "Expected an introspection finding"
    assert introspection_findings[0].severity == Severity.HIGH
    assert introspection_findings[0].cvss == 7.5


# ---------------------------------------------------------------------------
# scan() — _check_field_suggestions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_field_suggestion_leak(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() reports a MEDIUM finding when field suggestions are leaked."""
    suggestion_body = {
        "errors": [{"message": "Cannot query field 'usr'. Did you mean 'user'?"}]
    }
    mock_post = AsyncMock(return_value=_make_response(200, suggestion_body))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)

    suggestion_findings = [
        f for f in findings if "suggestion" in f.title.lower() or "field" in f.title.lower()
    ]
    assert suggestion_findings, "Expected a field suggestion finding"
    assert suggestion_findings[0].severity == Severity.MEDIUM
    assert suggestion_findings[0].cvss == 5.3


# ---------------------------------------------------------------------------
# scan() — _check_depth_dos
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_depth_dos_no_limit(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() reports a MEDIUM finding when no query depth limit is enforced."""
    mock_post = AsyncMock(return_value=_make_response(200, {"data": {}}))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)

    depth_findings = [f for f in findings if "depth" in f.title.lower()]
    assert depth_findings, "Expected a depth-limit finding"
    assert depth_findings[0].severity == Severity.MEDIUM
    assert depth_findings[0].cvss == 5.3


@pytest.mark.asyncio
async def test_depth_dos_protected(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() does not report a depth finding when the server enforces depth limits."""
    depth_protected_body = {
        "errors": [{"message": "Query depth limit of 10 exceeded"}]
    }
    mock_post = AsyncMock(return_value=_make_response(200, depth_protected_body))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)
    depth_findings = [f for f in findings if "depth" in f.title.lower()]
    assert not depth_findings


# ---------------------------------------------------------------------------
# scan() — _check_batching
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_batching_enabled(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() reports a MEDIUM finding when batching accepts 50 queries."""
    batch_response = [{"data": {"__typename": "Query"}}] * 50
    mock_post = AsyncMock(return_value=_make_response(200, batch_response))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)

    batching_findings = [f for f in findings if "batching" in f.title.lower()]
    assert batching_findings, "Expected a batching finding"
    assert batching_findings[0].severity == Severity.MEDIUM
    assert batching_findings[0].cvss == 5.3


@pytest.mark.asyncio
async def test_batching_disabled(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() does not report a batching finding when batching is rejected."""
    mock_post = AsyncMock(return_value=_make_response(400, {"error": "batching not supported"}))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)
    batching_findings = [f for f in findings if "batching" in f.title.lower()]
    assert not batching_findings


# ---------------------------------------------------------------------------
# scan() — _check_mutation_auth
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unauthenticated_mutation(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() reports a HIGH finding when a mutation succeeds without auth."""
    mutation_body = {"data": {"createUser": {"id": 1}}}
    mock_post = AsyncMock(return_value=_make_response(200, mutation_body))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)

    mutation_findings = [f for f in findings if "mutation" in f.title.lower()]
    assert mutation_findings, "Expected an unauthenticated mutation finding"
    assert mutation_findings[0].severity == Severity.HIGH
    assert mutation_findings[0].cvss == 8.1


@pytest.mark.asyncio
async def test_mutation_with_errors_not_flagged(
    mocker: Any, scanner: GraphQLScanner, graphql_service: Service
) -> None:
    """scan() does not flag mutations that return an errors key."""
    mutation_body = {"errors": [{"message": "Unauthorized"}]}
    mock_post = AsyncMock(return_value=_make_response(200, mutation_body))
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    mocker.patch("httpx.AsyncClient", return_value=mock_client)

    findings = await scanner.scan(graphql_service)
    mutation_findings = [f for f in findings if "mutation" in f.title.lower()]
    assert not mutation_findings
