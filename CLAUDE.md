# CLAUDE.md — dolphin_pen

This file is read by Claude Code at the start of every session.
Do not delete it. Update it when architectural decisions change.

---

## What this project is

`dolphin-pen` is a Python CLI tool for automated pen-testing of services
running on localhost. It is a developer tool — the implicit assumption
is that the operator owns the target. The scope guard hard-blocks
any target outside 127.0.0.0/8 and ::1.

---

## Non-negotiable constraints

1. **Scope guard is sacred.** `ScopeGuard` in `engine/orchestrator.py`
   must be checked before any network I/O. Never bypass it for tests —
   use the fixture app on 127.0.0.1 instead.

2. **safe_to_auto semantics.** An exploit sets `safe_to_auto = True`
   only if it makes zero writes, sends zero real credentials, and exfils
   nothing. When in doubt, set `False` and require manual confirmation.

3. **Async everywhere.** All network I/O uses `asyncio` + `httpx` (async
   client). Never use `requests` or synchronous sockets in module code.

4. **No silent failures.** A `ConnectionRefusedError` is a valid finding
   (port closed). Catch it, record it, don't swallow it.

---

## Tech stack (do not change without updating SKILLS.md)

| Concern            | Library              |
|--------------------|----------------------|
| CLI                | Typer + Rich         |
| HTTP client        | httpx (AsyncClient)  |
| Data models        | Pydantic v2          |
| ORM / DB           | SQLAlchemy 2 + SQLite|
| Migrations         | Alembic              |
| WebSocket          | websockets           |
| gRPC               | grpcio               |
| Logging            | structlog            |
| Testing            | pytest + pytest-asyncio |
| Linting            | ruff                 |
| Type checking      | mypy --strict        |

---

## Directory layout

```
dolphin_pen/
├── cli/          # Typer app, rich output helpers
├── engine/       # Orchestrator, ScopeGuard, RateLimiter
├── modules/      # Scanner subclasses (one file per protocol)
├── exploits/     # Exploit subclasses (one file per class)
├── store/        # SQLAlchemy models, db session factory
└── report/       # Renderer: JSON / Markdown / HTML
tests/
├── fixtures/     # vuln_app.py — deliberately vulnerable Flask app
├── unit/         # fast, no network
└── integration/  # spins up vuln_app, runs real scans
```

---

## Key interfaces (source of truth)

```python
# modules/base.py
class Scanner(ABC):
    async def discover(self, target: Target) -> list[Service]: ...
    async def scan(self, service: Service) -> list[RawFinding]: ...

# exploits/base.py
class Exploit(ABC):
    safe_to_auto: bool
    risk_class: RiskClass   # SAFE | DESTRUCTIVE | MANUAL
    async def check(self, service: Service) -> bool: ...
    async def execute(self, service: Service) -> ExploitResult: ...
```

If you change these interfaces, update this file and regenerate
stubs in all subclasses before committing.

---

## Severity → CVSS mapping used throughout

| Severity | CVSS range |
|----------|------------|
| CRITICAL | 9.0–10.0   |
| HIGH     | 7.0–8.9    |
| MEDIUM   | 4.0–6.9    |
| LOW      | 0.1–3.9    |
| INFO     | 0.0        |

---

## Environment variables

| Variable         | Default            | Purpose                     |
|------------------|--------------------|-----------------------------|
| DOLPHIN_PEN_DB     | ~/.dolphin-pen/db.sqlite | SQLite path             |
| DOLPHIN_PEN_RATE   | 10                 | Requests/sec rate limit     |
| DOLPHIN_PEN_ZAP    | http://localhost:8080 | ZAP API base URL         |
| DOLPHIN_PEN_DEBUG  | 0                  | Set 1 for structlog DEBUG   |

---

## Testing rules

- Unit tests: no real network, mock all I/O with `pytest-mock`
- Integration tests: only target `127.0.0.1:5000` (vuln_app fixture)
- Run unit tests with `make test`
- Run integration tests with `make test-integration` (requires vuln_app)
- CI runs unit tests only

---

## Commit conventions

```
feat:  new scanner/exploit module or CLI command
fix:   bug in existing module
chore: scaffold, deps, config
test:  tests only
docs:  README, docstrings
```

---

## What has been built (update as waves complete)

- [x] Wave 0 — scaffold
- [x] Wave 1A — store models
- [x] Wave 1B — base ABCs
- [x] Wave 1C — CLI skeleton
- [x] Wave 2A — port scanner
- [x] Wave 2B — HTTP/REST scanner
- [x] Wave 2C — GraphQL scanner
- [x] Wave 2D — WS/gRPC scanner
- [x] Wave 2E — webapp scanner
- [x] Wave 3A — SQLi exploit
- [x] Wave 3B — IDOR exploit
- [x] Wave 3C — SSRF exploit
- [x] Wave 3D — auth bypass exploit
- [x] Wave 4A — orchestrator
- [x] Wave 4B — report renderer
- [x] Wave 5  — integration + polish
