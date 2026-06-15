"""Unit tests for the dolphin_pen CLI (dolphin_pen/cli/main.py).

All tests use Typer's :class:`~typer.testing.CliRunner` and mock the
orchestrator / renderer so no real network activity is performed.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from dolphin_pen.cli.main import app

__all__: list[str] = []

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolate_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the config store at a throwaway file so tests never touch $HOME."""
    monkeypatch.setenv("DOLPHIN_PEN_CONFIG", str(tmp_path / "config.json"))


def _make_mock_session(session_id: str = "test-session-id") -> MagicMock:
    """Return a minimal ScanSessionORM-like mock."""
    session = MagicMock()
    session.id = session_id
    session.target = "127.0.0.1:3000"
    session.status = "complete"
    session.started_at = None
    session.finished_at = None
    return session


def _scan_patches() -> tuple[object, object, object]:
    """Return three patch context managers that stub the scan pipeline."""
    mock_session = _make_mock_session()
    mock_orch_instance = MagicMock()
    mock_orch_instance.run = AsyncMock(return_value=mock_session)
    mock_orch_instance._engine = MagicMock()

    orch_cls_patch = patch(
        "dolphin_pen.cli.main.ScanOrchestrator",
        return_value=mock_orch_instance,
    )
    session_patch = patch(
        "dolphin_pen.cli.main.get_session",
    )
    render_patch = patch(
        "dolphin_pen.cli.main.render",
        return_value="# mock report\n",
    )
    return orch_cls_patch, session_patch, render_patch


# ---------------------------------------------------------------------------
# scan command — validation (no network needed)
# ---------------------------------------------------------------------------


def test_scan_requires_target() -> None:
    """``dolphin_pen scan`` with no --target must fail (non-zero exit)."""
    result = runner.invoke(app, ["scan"])
    assert result.exit_code != 0


def test_scan_bad_target_format() -> None:
    """A target without a port component must exit with code 1."""
    result = runner.invoke(app, ["scan", "--target", "notahost"])
    assert result.exit_code == 1


def test_scan_bad_target_no_port() -> None:
    """A target that is only digits (no colon) must exit with code 1."""
    result = runner.invoke(app, ["scan", "--target", "127001"])
    assert result.exit_code == 1


def test_invalid_exploit_mode() -> None:
    """An unrecognised --exploit value must exit with code 1."""
    result = runner.invoke(
        app, ["scan", "--target", "127.0.0.1:3000", "--exploit", "badmode"]
    )
    assert result.exit_code == 1


def test_invalid_out_format() -> None:
    """An unrecognised --out value must exit with code 1."""
    result = runner.invoke(
        app, ["scan", "--target", "127.0.0.1:3000", "--out", "badformat"]
    )
    assert result.exit_code == 1


# ---------------------------------------------------------------------------
# scan command — successful runs (orchestrator + renderer mocked)
# ---------------------------------------------------------------------------


def test_scan_valid_target() -> None:
    """A well-formed HOST:PORT target must exit 0."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(app, ["scan", "--target", "127.0.0.1:3000"])
    assert result.exit_code == 0, result.output


def test_scan_valid_target_named_host() -> None:
    """A named host (localhost:8080) must also be accepted."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(app, ["scan", "--target", "localhost:8080"])
    assert result.exit_code == 0, result.output


def test_scan_default_options_reflected() -> None:
    """Scan completes successfully with default options."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(app, ["scan", "--target", "127.0.0.1:3000"])
    assert result.exit_code == 0, result.output


def test_scan_exploit_manual() -> None:
    """``--exploit manual`` is a valid mode and must exit 0."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(
            app, ["scan", "--target", "127.0.0.1:3000", "--exploit", "manual"]
        )
    assert result.exit_code == 0, result.output


def test_scan_exploit_none() -> None:
    """``--exploit none`` is a valid mode and must exit 0."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(
            app, ["scan", "--target", "127.0.0.1:3000", "--exploit", "none"]
        )
    assert result.exit_code == 0, result.output


def test_scan_out_json() -> None:
    """``--out json`` is a valid format and must exit 0."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(
            app, ["scan", "--target", "127.0.0.1:3000", "--out", "json"]
        )
    assert result.exit_code == 0, result.output


def test_scan_out_html() -> None:
    """``--out html`` is a valid format and must exit 0."""
    orch_p, sess_p, render_p = _scan_patches()
    with orch_p, sess_p as mock_sess, render_p:
        mock_sess.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(
            app, ["scan", "--target", "127.0.0.1:3000", "--out", "html"]
        )
    assert result.exit_code == 0, result.output


# ---------------------------------------------------------------------------
# report command
# ---------------------------------------------------------------------------


def test_report_requires_session() -> None:
    """``dolphin_pen report`` with no --session must fail (non-zero exit)."""
    result = runner.invoke(app, ["report"])
    assert result.exit_code != 0


def test_report_with_session() -> None:
    """``dolphin_pen report --session <uuid>`` must exit 0."""
    mock_session = _make_mock_session()
    with (
        patch("dolphin_pen.cli.main.get_engine"),
        patch(
            "dolphin_pen.cli.main.load_session_findings",
            return_value=(mock_session, []),
        ),
        patch("dolphin_pen.cli.main.render", return_value="# report\n"),
    ):
        result = runner.invoke(
            app, ["report", "--session", "00000000-0000-0000-0000-000000000001"]
        )
    assert result.exit_code == 0, result.output


def test_report_invalid_out_format() -> None:
    """An unrecognised --out value for report must exit with code 1."""
    result = runner.invoke(
        app,
        ["report", "--session", "00000000-0000-0000-0000-000000000001", "--out", "xml"],
    )
    assert result.exit_code == 1


# ---------------------------------------------------------------------------
# list command
# ---------------------------------------------------------------------------


def test_list_sessions_empty() -> None:
    """``dolphin_pen list`` with no sessions in DB must print 'No sessions'."""
    with (
        patch("dolphin_pen.cli.main.get_engine"),
        patch("dolphin_pen.cli.main.get_session") as mock_ctx,
    ):
        mock_ctx.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert "No sessions" in result.output


def test_list_sessions() -> None:
    """``dolphin_pen list`` must exit 0."""
    with (
        patch("dolphin_pen.cli.main.get_engine"),
        patch("dolphin_pen.cli.main.get_session") as mock_ctx,
    ):
        mock_ctx.return_value.__enter__.return_value.scalars.return_value = []
        result = runner.invoke(app, ["list"])
    assert result.exit_code == 0


# ---------------------------------------------------------------------------
# config command
# ---------------------------------------------------------------------------


def test_config_show() -> None:
    """``dolphin_pen config`` with no --set must exit 0 and show defaults."""
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0
    assert "DOLPHIN_PEN_RATE" in result.output


def test_config_show_all_keys() -> None:
    """Config show must include all four documented env-var keys."""
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0
    for key in ("DOLPHIN_PEN_DB", "DOLPHIN_PEN_RATE", "DOLPHIN_PEN_ZAP", "DOLPHIN_PEN_DEBUG"):
        assert key in result.output


def test_config_set() -> None:
    """``dolphin_pen config --set KEY=VALUE`` must exit 0 and echo the pair."""
    result = runner.invoke(app, ["config", "--set", "DOLPHIN_PEN_RATE=5"])
    assert result.exit_code == 0
    assert "DOLPHIN_PEN_RATE=5" in result.output


def test_config_set_arbitrary_key() -> None:
    """``--set`` accepts any KEY=VALUE pair and echoes it."""
    result = runner.invoke(app, ["config", "--set", "DOLPHIN_PEN_DEBUG=1"])
    assert result.exit_code == 0
    assert "DOLPHIN_PEN_DEBUG=1" in result.output
