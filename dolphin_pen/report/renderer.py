"""Report renderers for dolphin_pen scan sessions.

Supports three output formats:
  - JSON  — structured machine-readable dump
  - Markdown — human-readable report
  - HTML — self-contained single-file report with Chart.js donut chart,
            sortable findings table, and collapsible evidence blocks
"""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

import structlog
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from dolphin_pen.store.models import FindingORM, ScanSessionORM

__all__ = [
    "render",
    "render_json",
    "render_markdown",
    "render_html",
    "render_format",
    "ReportFormat",
    "load_session_findings",
]

log = structlog.get_logger(__name__)

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#fbc02d",
    "LOW": "#1976d2",
    "INFO": "#757575",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _count_by_severity(findings: list[FindingORM]) -> dict[str, int]:
    """Return a dict with counts per severity level."""
    counts: dict[str, int] = {s: 0 for s in _SEVERITY_ORDER}
    for f in findings:
        sev = f.severity.upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def _parse_evidence(evidence: str) -> Any:
    """Parse the evidence JSON string; return raw string on failure."""
    try:
        return json.loads(evidence)
    except (json.JSONDecodeError, TypeError):
        return evidence


def _dt_str(dt: Any) -> str:
    """Convert a datetime (or None) to an ISO string."""
    if dt is None:
        return ""
    try:
        return str(dt.isoformat())
    except AttributeError:
        return str(dt)


def _sorted_findings(findings: list[FindingORM]) -> list[FindingORM]:
    """Return findings sorted by CVSS descending."""
    return sorted(findings, key=lambda f: f.cvss, reverse=True)


# ---------------------------------------------------------------------------
# render_json
# ---------------------------------------------------------------------------


def render_json(session: ScanSessionORM, findings: list[FindingORM]) -> str:
    """Render a full structured JSON dump of the session and its findings.

    Findings are sorted by CVSS score descending.

    Args:
        session: The :class:`~dolphin_pen.store.models.ScanSessionORM` to report on.
        findings: All :class:`~dolphin_pen.store.models.FindingORM` rows for the session.

    Returns:
        A pretty-printed JSON string.
    """
    counts = _count_by_severity(findings)
    exploited_count = sum(1 for f in findings if f.exploited)

    payload: dict[str, Any] = {
        "session": {
            "id": session.id,
            "target": session.target,
            "started_at": _dt_str(session.started_at),
            "finished_at": _dt_str(session.finished_at),
            "status": session.status,
        },
        "summary": {
            "total": len(findings),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "info": counts["INFO"],
            "exploited": exploited_count,
        },
        "findings": [
            {
                "id": f.id,
                "module": f.module,
                "title": f.title,
                "severity": f.severity,
                "cvss": f.cvss,
                "description": f.description,
                "evidence": _parse_evidence(f.evidence),
                "exploited": f.exploited,
                "remediation": f.remediation,
            }
            for f in _sorted_findings(findings)
        ],
    }

    log.debug("report.json.rendered", session_id=session.id, total=len(findings))
    return json.dumps(payload, indent=2)


# ---------------------------------------------------------------------------
# render_markdown
# ---------------------------------------------------------------------------


def render_markdown(session: ScanSessionORM, findings: list[FindingORM]) -> str:
    """Render a human-readable Markdown report.

    Includes a summary table and one section per finding, with evidence
    shown as a fenced JSON block.

    Args:
        session: The scan session to report on.
        findings: All findings for the session.

    Returns:
        A Markdown-formatted string.
    """
    counts = _count_by_severity(findings)
    exploited_count = sum(1 for f in findings if f.exploited)
    total = len(findings)

    lines: list[str] = []

    # Header
    lines.append("# dolphin_pen Report")
    lines.append("")
    lines.append(f"**Target:** {session.target}  ")
    lines.append(f"**Session:** {session.id}  ")
    lines.append(f"**Scanned:** {_dt_str(session.started_at)}  ")
    lines.append(f"**Status:** {session.status}  ")
    lines.append("")

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in _SEVERITY_ORDER:
        lines.append(f"| {sev} | {counts[sev]} |")
    lines.append(f"| **Total**| **{total}** |")
    lines.append("")
    lines.append(f"{total} findings · {exploited_count} exploited")
    lines.append("")

    if not findings:
        lines.append("*No findings for this session.*")
        return "\n".join(lines)

    # Findings
    lines.append("## Findings")
    lines.append("")

    for f in _sorted_findings(findings):
        exploited_label = "Yes" if f.exploited else "No"
        lines.append(f"### [{f.severity}] {f.title}")
        lines.append("")
        lines.append(f"- **Module:** {f.module}  ")
        lines.append(f"- **CVSS:** {f.cvss}  ")
        lines.append(f"- **Exploited:** {exploited_label}  ")
        lines.append("")
        lines.append("**Description:**  ")
        lines.append(f.description)
        lines.append("")
        lines.append("**Evidence:**")
        evidence_str = json.dumps(_parse_evidence(f.evidence), indent=2)
        lines.append("```json")
        lines.append(evidence_str)
        lines.append("```")
        lines.append("")
        lines.append("**Remediation:**  ")
        lines.append(f.remediation)
        lines.append("")
        lines.append("---")
        lines.append("")

    log.debug("report.markdown.rendered", session_id=session.id, total=total)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# render_html
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>dolphin_pen Report — {target}</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      margin: 0; padding: 24px;
      background: #f5f5f5; color: #212121;
    }}
    h1 {{ font-size: 1.6rem; margin-bottom: 4px; }}
    h2 {{ font-size: 1.2rem; margin-top: 32px; margin-bottom: 12px; }}
    .meta {{ color: #555; font-size: 0.9rem; margin-bottom: 24px; }}
    .meta span {{ margin-right: 20px; }}
    .card {{
      background: #fff; border-radius: 8px;
      box-shadow: 0 1px 4px rgba(0,0,0,.12);
      padding: 20px; margin-bottom: 20px;
    }}
    /* Chart */
    .chart-wrap {{
      display: flex; align-items: center; gap: 32px; flex-wrap: wrap;
    }}
    #donut-canvas {{ max-width: 220px; max-height: 220px; }}
    .legend {{ list-style: none; padding: 0; margin: 0; }}
    .legend li {{
      display: flex; align-items: center;
      gap: 8px; margin-bottom: 6px; font-size: 0.9rem;
    }}
    .legend-dot {{
      width: 12px; height: 12px; border-radius: 50%; flex-shrink: 0;
    }}
    /* Table */
    table {{
      width: 100%; border-collapse: collapse; font-size: 0.9rem;
    }}
    th {{
      text-align: left; padding: 10px 12px;
      background: #eeeeee; border-bottom: 2px solid #ccc;
      cursor: pointer; user-select: none; white-space: nowrap;
    }}
    th:hover {{ background: #e0e0e0; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #e0e0e0; }}
    tr:last-child td {{ border-bottom: none; }}
    .badge {{
      display: inline-block; padding: 2px 8px;
      border-radius: 4px; font-size: 0.78rem; font-weight: 600;
      color: #fff; text-transform: uppercase;
    }}
    .sev-CRITICAL {{ background: #d32f2f; }}
    .sev-HIGH     {{ background: #f57c00; }}
    .sev-MEDIUM   {{ background: #fbc02d; color: #333; }}
    .sev-LOW      {{ background: #1976d2; }}
    .sev-INFO     {{ background: #757575; }}
    /* Evidence block */
    details {{ margin-top: 8px; }}
    details summary {{
      cursor: pointer; font-weight: 600; font-size: 0.85rem;
      color: #1565c0;
    }}
    details pre {{
      background: #263238; color: #cfd8dc;
      padding: 12px; border-radius: 4px;
      overflow-x: auto; font-size: 0.82rem;
      margin: 8px 0 0 0;
    }}
    /* Sort indicator */
    th[data-sort]::after {{ content: " ↕"; color: #999; font-size: 0.7rem; }}
    th[data-sort="asc"]::after  {{ content: " ↑"; color: #333; }}
    th[data-sort="desc"]::after {{ content: " ↓"; color: #333; }}
  </style>
</head>
<body>
  <h1>dolphin_pen Report</h1>
  <div class="meta">
    <span><strong>Target:</strong> {target}</span>
    <span><strong>Session:</strong> {session_id}</span>
    <span><strong>Scanned:</strong> {started_at}</span>
    <span><strong>Status:</strong> {status}</span>
  </div>

  <div class="card">
    <h2 style="margin-top:0">Summary</h2>
    <div class="chart-wrap">
      <canvas id="donut-canvas"></canvas>
      <ul class="legend" id="legend"></ul>
    </div>
    <p id="summary-text" style="margin-top:16px;font-size:0.95rem;">{total} findings · {exploited_count} exploited</p>
  </div>

  <div class="card">
    <h2 style="margin-top:0">Findings</h2>
    <table id="findings-table">
      <thead>
        <tr>
          <th data-col="severity">Severity</th>
          <th data-col="title">Title</th>
          <th data-col="module">Module</th>
          <th data-col="cvss">CVSS</th>
          <th data-col="exploited">Exploited</th>
          <th>Evidence</th>
        </tr>
      </thead>
      <tbody id="findings-body"></tbody>
    </table>
  </div>

  <script>
  (function () {{
    var DATA = {json_data};

    var SEV_COLORS = {{
      CRITICAL: "#d32f2f",
      HIGH:     "#f57c00",
      MEDIUM:   "#fbc02d",
      LOW:      "#1976d2",
      INFO:     "#757575"
    }};
    var SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

    // ---- Donut chart ----
    var counts = DATA.summary;
    var labels = SEV_ORDER.filter(function(s) {{ return counts[s.toLowerCase()] > 0; }});
    var values = labels.map(function(s) {{ return counts[s.toLowerCase()]; }});
    var colors = labels.map(function(s) {{ return SEV_COLORS[s]; }});

    new Chart(document.getElementById("donut-canvas"), {{
      type: "doughnut",
      data: {{
        labels: labels,
        datasets: [{{ data: values, backgroundColor: colors, borderWidth: 2 }}]
      }},
      options: {{
        plugins: {{ legend: {{ display: false }} }},
        cutout: "65%",
        responsive: true,
        maintainAspectRatio: true
      }}
    }});

    // Legend
    var legend = document.getElementById("legend");
    SEV_ORDER.forEach(function(sev) {{
      var cnt = counts[sev.toLowerCase()];
      if (cnt === 0) return;
      var li = document.createElement("li");
      li.innerHTML =
        '<span class="legend-dot" style="background:' + SEV_COLORS[sev] + '"></span>' +
        '<strong>' + sev + '</strong>: ' + cnt;
      legend.appendChild(li);
    }});

    // Summary text
    document.getElementById("summary-text").textContent =
      counts.total + " findings · " + counts.exploited + " exploited";

    // ---- Findings table ----
    var findings = DATA.findings.slice();
    var sortState = {{ col: "cvss", dir: "desc" }};

    function renderTable() {{
      var tbody = document.getElementById("findings-body");
      tbody.innerHTML = "";
      findings.forEach(function(f) {{
        var tr = document.createElement("tr");
        var evidenceStr = JSON.stringify(f.evidence, null, 2);
        tr.innerHTML =
          '<td><span class="badge sev-' + f.severity + '">' + f.severity + '</span></td>' +
          '<td>' + escHtml(f.title) + '</td>' +
          '<td>' + escHtml(f.module) + '</td>' +
          '<td>' + f.cvss.toFixed(1) + '</td>' +
          '<td>' + (f.exploited ? "Yes" : "No") + '</td>' +
          '<td><details><summary>Evidence</summary><pre>' + escHtml(evidenceStr) + '</pre></details></td>';
        tbody.appendChild(tr);
      }});
    }}

    function escHtml(s) {{
      return String(s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }}

    function sortFindings(col, dir) {{
      var mult = (dir === "asc") ? 1 : -1;
      findings.sort(function(a, b) {{
        var av = a[col], bv = b[col];
        if (typeof av === "string") av = av.toLowerCase();
        if (typeof bv === "string") bv = bv.toLowerCase();
        if (av < bv) return -1 * mult;
        if (av > bv) return  1 * mult;
        return 0;
      }});
    }}

    // Header click → sort
    document.querySelectorAll("#findings-table th[data-col]").forEach(function(th) {{
      th.addEventListener("click", function() {{
        var col = th.getAttribute("data-col");
        var dir = (sortState.col === col && sortState.dir === "asc") ? "desc" : "asc";
        sortState = {{ col: col, dir: dir }};
        // Update indicator attrs
        document.querySelectorAll("#findings-table th[data-col]").forEach(function(h) {{
          h.removeAttribute("data-sort");
        }});
        th.setAttribute("data-sort", dir);
        sortFindings(col, dir);
        renderTable();
      }});
    }});

    // Initial render (already sorted by cvss desc from server)
    renderTable();
  }})();
  </script>
</body>
</html>
"""


def render_html(session: ScanSessionORM, findings: list[FindingORM]) -> str:
    """Render a self-contained single-file HTML report.

    Features:
    - Severity donut chart via Chart.js (CDN)
    - Sortable findings table
    - Collapsible evidence blocks using ``<details>``
    - Severity colour coding
    - All finding data embedded as a JSON blob; no server required

    Args:
        session: The scan session to report on.
        findings: All findings for the session.

    Returns:
        A valid HTML string viewable in any modern browser.
    """
    counts = _count_by_severity(findings)
    exploited_count = sum(1 for f in findings if f.exploited)
    total = len(findings)

    json_payload: dict[str, Any] = {
        "session": {
            "id": session.id,
            "target": session.target,
            "started_at": _dt_str(session.started_at),
            "finished_at": _dt_str(session.finished_at),
            "status": session.status,
        },
        "summary": {
            "total": total,
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "info": counts["INFO"],
            "exploited": exploited_count,
        },
        "findings": [
            {
                "id": f.id,
                "module": f.module,
                "title": f.title,
                "severity": f.severity,
                "cvss": f.cvss,
                "description": f.description,
                "evidence": _parse_evidence(f.evidence),
                "exploited": f.exploited,
                "remediation": f.remediation,
            }
            for f in _sorted_findings(findings)
        ],
    }

    html = _HTML_TEMPLATE.format(
        target=session.target,
        session_id=session.id,
        started_at=_dt_str(session.started_at),
        status=session.status,
        json_data=json.dumps(json_payload),
        total=total,
        exploited_count=exploited_count,
    )

    log.debug("report.html.rendered", session_id=session.id, total=total)
    return html


# ---------------------------------------------------------------------------
# render dispatcher
# ---------------------------------------------------------------------------


class ReportFormat(StrEnum):
    """Supported report output formats."""

    JSON = "json"
    MARKDOWN = "md"
    HTML = "html"


def render(
    session: ScanSessionORM,
    findings: list[FindingORM],
    format: ReportFormat = ReportFormat.MARKDOWN,
) -> str:
    """Dispatch to the appropriate renderer based on *format*.

    Args:
        session: The scan session to report on.
        findings: All findings for the session.
        format: One of :attr:`ReportFormat.JSON`, :attr:`ReportFormat.MARKDOWN`,
            or :attr:`ReportFormat.HTML`.

    Returns:
        Rendered report as a string in the requested format.
    """
    if format == ReportFormat.JSON:
        return render_json(session, findings)
    if format == ReportFormat.HTML:
        return render_html(session, findings)
    return render_markdown(session, findings)


# Alias kept for backwards compatibility / explicit export
render_format = render


# ---------------------------------------------------------------------------
# DB loader helper
# ---------------------------------------------------------------------------


def load_session_findings(
    session_id: str,
    engine: Engine,
) -> tuple[ScanSessionORM, list[FindingORM]]:
    """Load a session and its findings from the database.

    Args:
        session_id: The UUID string of the scan session to load.
        engine: A SQLAlchemy engine connected to the dolphin_pen database.

    Returns:
        A tuple of ``(ScanSessionORM, list[FindingORM])``.

    Raises:
        ValueError: If no session with *session_id* exists in the database.
    """
    with Session(engine) as db:
        scan_session = db.get(ScanSessionORM, session_id)
        if scan_session is None:
            raise ValueError(f"Session {session_id!r} not found in database")

        findings = list(
            db.scalars(
                select(FindingORM).where(FindingORM.session_id == session_id)
            ).all()
        )

    log.debug(
        "report.session.loaded",
        session_id=session_id,
        findings=len(findings),
    )
    return scan_session, findings
