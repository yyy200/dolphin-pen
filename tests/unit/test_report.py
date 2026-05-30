"""Unit tests for dolphin_pen.report.renderer."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from dolphin_pen.report.renderer import (
    ReportFormat,
    render,
    render_html,
    render_json,
    render_markdown,
)
from dolphin_pen.store.models import FindingORM, ScanSessionORM


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_session() -> ScanSessionORM:
    return ScanSessionORM(
        id="test-session-id",
        target="127.0.0.1:5000",
        started_at=datetime(2024, 1, 1, 12, 0, 0),
        finished_at=datetime(2024, 1, 1, 12, 5, 0),
        status="complete",
    )


@pytest.fixture
def sample_findings() -> list[FindingORM]:
    return [
        FindingORM(
            id="f1",
            session_id="test-session-id",
            module="http",
            title="JWT none-algorithm accepted",
            severity="CRITICAL",
            cvss=9.1,
            description="JWT alg:none accepted",
            evidence='{"token": "xxx"}',
            exploited=True,
            safe_to_auto=True,
            remediation="Validate JWT algorithm",
        ),
        FindingORM(
            id="f2",
            session_id="test-session-id",
            module="graphql",
            title="Introspection enabled",
            severity="HIGH",
            cvss=7.5,
            description="GraphQL schema exposed",
            evidence="{}",
            exploited=False,
            safe_to_auto=True,
            remediation="Disable introspection",
        ),
    ]


# ---------------------------------------------------------------------------
# render_json
# ---------------------------------------------------------------------------


def test_render_json_structure(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_json(sample_session, sample_findings)
    data = json.loads(result)
    assert "session" in data
    assert "findings" in data
    assert "summary" in data
    assert data["summary"]["total"] == 2
    assert data["summary"]["critical"] == 1


def test_render_json_sorted_by_cvss(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_json(sample_session, sample_findings)
    data = json.loads(result)
    cvss_vals = [f["cvss"] for f in data["findings"]]
    assert cvss_vals == sorted(cvss_vals, reverse=True)


def test_render_json_session_fields(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    data = json.loads(render_json(sample_session, sample_findings))
    sess = data["session"]
    assert sess["id"] == "test-session-id"
    assert sess["target"] == "127.0.0.1:5000"
    assert sess["status"] == "complete"


def test_render_json_summary_counts(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    data = json.loads(render_json(sample_session, sample_findings))
    s = data["summary"]
    assert s["critical"] == 1
    assert s["high"] == 1
    assert s["medium"] == 0
    assert s["low"] == 0
    assert s["info"] == 0
    assert s["exploited"] == 1


def test_render_json_evidence_parsed(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    data = json.loads(render_json(sample_session, sample_findings))
    # CRITICAL finding is first (highest cvss)
    first = data["findings"][0]
    assert first["evidence"] == {"token": "xxx"}


# ---------------------------------------------------------------------------
# render_markdown
# ---------------------------------------------------------------------------


def test_render_markdown_contains_title(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_markdown(sample_session, sample_findings)
    assert "JWT none-algorithm accepted" in result
    assert "CRITICAL" in result
    assert "127.0.0.1:5000" in result


def test_render_markdown_summary_table(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_markdown(sample_session, sample_findings)
    assert "| CRITICAL |" in result
    assert "| HIGH |" in result


def test_render_markdown_has_header(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_markdown(sample_session, sample_findings)
    assert result.startswith("# dolphin_pen Report")


def test_render_markdown_remediation_present(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_markdown(sample_session, sample_findings)
    assert "Validate JWT algorithm" in result
    assert "Disable introspection" in result


def test_render_markdown_evidence_fenced(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_markdown(sample_session, sample_findings)
    assert "```json" in result


# ---------------------------------------------------------------------------
# render_html
# ---------------------------------------------------------------------------


def test_render_html_has_chart(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "chart.js" in result.lower()
    assert "<canvas" in result


def test_render_html_has_findings_table(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "JWT none-algorithm accepted" in result
    assert "Introspection enabled" in result


def test_render_html_has_collapsible_evidence(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "<details" in result


def test_render_html_is_valid_html(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "<html" in result.lower()
    assert "</html>" in result.lower()
    assert "<body" in result.lower()


def test_render_html_embeds_json(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "<script>" in result
    assert "var DATA" in result


def test_render_html_severity_colors(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render_html(sample_session, sample_findings)
    assert "#d32f2f" in result  # CRITICAL red
    assert "#f57c00" in result  # HIGH orange


# ---------------------------------------------------------------------------
# render dispatcher
# ---------------------------------------------------------------------------


def test_render_dispatcher(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    assert render(sample_session, sample_findings, ReportFormat.JSON).startswith("{")
    assert "# dolphin_pen" in render(
        sample_session, sample_findings, ReportFormat.MARKDOWN
    )
    assert "<html" in render(
        sample_session, sample_findings, ReportFormat.HTML
    ).lower()


def test_render_default_is_markdown(
    sample_session: ScanSessionORM, sample_findings: list[FindingORM]
) -> None:
    result = render(sample_session, sample_findings)
    assert "# dolphin_pen Report" in result


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_render_empty_findings(sample_session: ScanSessionORM) -> None:
    result = render_json(sample_session, [])
    data = json.loads(result)
    assert data["summary"]["total"] == 0
    assert data["summary"]["exploited"] == 0
    assert data["findings"] == []


def test_render_markdown_empty_findings(sample_session: ScanSessionORM) -> None:
    result = render_markdown(sample_session, [])
    assert "0 findings" in result


def test_render_html_empty_findings(sample_session: ScanSessionORM) -> None:
    result = render_html(sample_session, [])
    assert "<html" in result.lower()
    assert "0 findings" in result


def test_render_json_no_finished_at(sample_session: ScanSessionORM) -> None:
    sample_session.finished_at = None
    data = json.loads(render_json(sample_session, []))
    assert data["session"]["finished_at"] == ""
