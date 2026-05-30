# SKILLS.md — coding conventions & stack reference

Read this before writing any code. It is the single source of truth
for dependencies, patterns, and style for every subagent in this project.

---

## Package versions (pin these in pyproject.toml)

```toml
[project]
name = "dolphin-pen"
version = "0.1.0"
requires-python = ">=3.11"

dependencies = [
  "typer>=0.12",
  "rich>=13",
  "httpx>=0.27",
  "pydantic>=2.7",
  "sqlalchemy>=2.0",
  "alembic>=1.13",
  "websockets>=12",
  "grpcio>=1.63",
  "grpcio-reflection>=1.63",
  "structlog>=24",
  "python-jose[cryptography]>=3.3",
  "gql[httpx]>=3.5",
  "python-nmap>=1.6",
  "python-owasp-zap-v2.4>=0.0.21",
]

[project.optional-dependencies]
dev = [
  "pytest>=8",
  "pytest-asyncio>=0.23",
  "pytest-mock>=3.14",
  "mypy>=1.10",
  "ruff>=0.4",
  "flask>=3",           # for vuln_app fixture only
]

[project.scripts]
dolphin-pen = "dolphin_pen.cli.main:app"
```

---

## Async patterns

Always use `httpx.AsyncClient` as a context manager:

```python
async with httpx.AsyncClient(timeout=10.0) as client:
    resp = await client.get(url)
```

For concurrent module execution:

```python
results = await asyncio.gather(
    *[module.scan(service) for module in active_modules],
    return_exceptions=True,   # never let one module crash others
)
```

Always handle `return_exceptions=True` — check each result for
`isinstance(r, Exception)` and log it as an INFO finding.

---

## Pydantic v2 patterns

```python
from pydantic import BaseModel, Field
from uuid import uuid4, UUID
from datetime import datetime

class Finding(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    session_id: UUID
    module: str
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    cvss: float = Field(ge=0.0, le=10.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
    exploited: bool = False
    safe_to_auto: bool = False
    remediation: str = ""
```

Use `model_validate`, not `parse_obj`. Use `model_dump`, not `dict()`.

---

## SQLAlchemy 2 patterns

```python
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, DeclarativeBase

class Base(DeclarativeBase):
    pass

# Always use context managers for sessions
with Session(engine) as session:
    findings = session.scalars(
        select(FindingORM).where(FindingORM.session_id == session_id)
    ).all()
```

Use `mapped_column` and `Mapped[T]` annotations (SQLAlchemy 2 style).
Never use the legacy `Column(String)` style.

---

## Subprocess wrappers (nmap, sqlmap, grpcurl, zap)

Pattern for all external tool calls:

```python
import asyncio
import shutil

async def run_tool(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Run an external tool. Returns (returncode, stdout, stderr)."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise
    return proc.returncode, stdout.decode(), stderr.decode()

def tool_available(name: str) -> bool:
    return shutil.which(name) is not None
```

Always call `tool_available()` before invoking an external binary.
If unavailable, return an INFO finding: "Tool `X` not installed — skip".

---

## Structlog setup

```python
import structlog

log = structlog.get_logger(__name__)

# Usage
log.debug("scan.started", target=str(target), modules=module_names)
log.warning("tool.missing", tool="zap", effect="webapp module skipped")
log.error("exploit.failed", exploit="sqli", error=str(e))
```

Never use `print()` in module code. Use `rich.console.Console` only in
`cli/output.py`. Everywhere else use `structlog`.

---

## Rich output patterns (cli/output.py only)

```python
from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "blue",
    "INFO":     "dim",
}

def findings_table(findings: list[Finding]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, show_lines=False)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Title")
    table.add_column("Module", style="dim")
    table.add_column("CVSS", justify="right", width=6)
    for f in sorted(findings, key=lambda x: x.cvss, reverse=True):
        table.add_row(
            f"[{SEVERITY_STYLE[f.severity]}]{f.severity}[/]",
            f.title,
            f.module,
            f"{f.cvss:.1f}",
        )
    return table
```

---

## Error handling conventions

Define project exceptions in `dolphin_pen/exceptions.py`:

```python
class DolphinPenError(Exception): ...
class OutOfScopeError(DolphinPenError): ...
class ToolNotInstalledError(DolphinPenError): ...
class ScanTimeoutError(DolphinPenError): ...
class ModuleError(DolphinPenError):
    def __init__(self, module: str, cause: Exception):
        self.module = module
        self.cause = cause
```

Raise `OutOfScopeError` immediately in `ScopeGuard` — never let it
propagate silently. Surface `ToolNotInstalledError` as an INFO finding,
not a crash.

---

## Testing conventions

```python
# Unit test — always mock network
@pytest.mark.asyncio
async def test_http_scanner_detects_missing_cors(mock_httpx):
    mock_httpx.get.return_value = httpx.Response(200, headers={})
    scanner = HttpApiScanner()
    findings = await scanner.scan(service_fixture)
    assert any("CORS" in f.title for f in findings)

# Fixture for a Service object
@pytest.fixture
def service_fixture() -> Service:
    return Service(host="127.0.0.1", port=3000, protocol="http")
```

Mark all async tests with `@pytest.mark.asyncio`.
Use `pytest-mock`'s `mocker.patch` for all external calls.
Integration tests go in `tests/integration/` and are skipped in CI
unless `DOLPHIN_PEN_RUN_INTEGRATION=1` is set.

---

## Mypy config (pyproject.toml)

```toml
[tool.mypy]
strict = true
plugins = ["pydantic.mypy"]
ignore_missing_imports = true   # for grpcio stubs
```

All public functions need return type annotations.
Use `reveal_type()` sparingly, remove before commit.

---

## Ruff config (pyproject.toml)

```toml
[tool.ruff]
line-length = 88
target-version = "py311"
select = ["E", "F", "I", "UP", "B", "SIM", "TCH"]
ignore = ["E501"]
```

---

## Makefile targets

```makefile
install:
	pip install -e ".[dev]"

test:
	pytest tests/unit -v

test-integration:
	DOLPHIN_PEN_RUN_INTEGRATION=1 pytest tests/integration -v

lint:
	ruff check dolphin_pen/
	mypy --strict dolphin_pen/

scan:
	dolphin-pen scan --target localhost:$(PORT)
```

---

## What NOT to do

- Never use `requests` — use `httpx` async only
- Never use `print()` outside `cli/output.py`
- Never hardcode `localhost` — always pass `target.host`
- Never catch bare `Exception` without re-raising or logging
- Never set `safe_to_auto = True` on any exploit that sends credentials
- Never target IPs outside `127.0.0.0/8` — `ScopeGuard` will raise
- Never write to disk outside `~/.dolphin-pen/` without user confirmation
