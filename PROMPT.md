# dolphin_pen — orchestration prompt for Claude Code

You are the orchestrator for building `dolphin-pen`, a CLI-based automated
pen-testing tool that scans localhost services. Read `CLAUDE.md`,
`PROJECT.md`, and `SKILLS.md` in full before doing anything else.

## Your job

Spawn subagents to build the project in parallel where dependencies allow.
After each subagent completes, verify its output before moving to the next
wave. Do not proceed to a wave if any task in the prior wave has failing
tests or import errors.

---

## Wave 0 — scaffold (do this yourself, no subagents)

1. Create the full directory tree from `PROJECT.md § Structure`.
2. Write `pyproject.toml` with all dependencies from `SKILLS.md § Stack`.
3. Write a root `Makefile` with targets: `install`, `test`, `lint`, `scan`.
4. Create empty `__init__.py` files throughout.
5. Commit as "chore: initial scaffold".

---

## Wave 1 — base abstractions (3 parallel subagents)

Each subagent works in its own module. They share no state — safe to run
in parallel.

### Subagent 1A — data models & store
**Files:** `dolphin_pen/store/models.py`, `dolphin_pen/store/db.py`

Build the SQLAlchemy models and session factory:
- `ScanSession`: id (uuid), target, started_at, finished_at, status
- `Finding`: id, session_id (FK), module, title, severity (CRITICAL/HIGH/
  MEDIUM/LOW/INFO), cvss (float), description, evidence (JSON), exploited (bool),
  safe_to_auto (bool), remediation
- `ExploitAttempt`: id, finding_id (FK), exploit_class, outcome, output (text),
  timestamp

Use SQLite by default. Path configurable via `DOLPHIN_PEN_DB` env var.
Write Alembic migration for initial schema.
Write `pytest` unit tests: create session, insert finding, query by severity.

### Subagent 1B — base scanner & exploit ABCs
**Files:** `dolphin_pen/modules/base.py`, `dolphin_pen/exploits/base.py`

```python
# modules/base.py
class Scanner(ABC):
    name: str
    description: str

    async def discover(self, target: Target) -> list[Service]: ...
    async def scan(self, service: Service) -> list[RawFinding]: ...

# exploits/base.py
class Exploit(ABC):
    name: str
    cve: str | None
    safe_to_auto: bool          # True = no writes, no real creds, no exfil
    risk_class: RiskClass       # SAFE | DESTRUCTIVE | MANUAL

    async def check(self, service: Service) -> bool: ...    # is target vulnerable?
    async def execute(self, service: Service) -> ExploitResult: ...
```

Also define shared dataclasses: `Target`, `Service`, `RawFinding`,
`ExploitResult`, `RiskClass`. Use `pydantic` v2 for all models.
Write unit tests that instantiate stub implementations.

### Subagent 1C — CLI skeleton
**Files:** `dolphin_pen/cli/main.py`, `dolphin_pen/cli/output.py`

Build the Typer CLI with these subcommands:
```
dolphin-pen scan   --target HOST:PORT [--modules all|port,http,graphql,ws,grpc,webapp]
                 [--exploit auto|manual|none] [--rate-limit N] [--out json|md|html]
dolphin-pen report --session SESSION_ID [--out json|md|html]
dolphin-pen list   # list past sessions with summary
dolphin-pen config # show/set config (db path, default rate limit)
```

Use `rich` for all terminal output: progress bars per module, coloured
severity badges, a findings table on completion.
No real scanning logic yet — stub the orchestrator call.
Write tests using Typer's test client.

---

## Wave 2 — scanner modules (5 parallel subagents)

All extend `Scanner` from Wave 1B. Each must pass `mypy --strict`.

### Subagent 2A — port scanner
**File:** `dolphin_pen/modules/port.py`

- Use `asyncio` raw sockets for fast SYN-equivalent probing on localhost
- Fall back to `python-nmap` for service version detection
- Detect protocol: HTTP, HTTPS, gRPC (h2), WebSocket upgrade, raw TCP
- Return `Service` objects with port, protocol, banner, version

### Subagent 2B — HTTP / REST API scanner
**File:** `dolphin_pen/modules/http_api.py`

Checks to implement (all via `httpx` async):
- OpenAPI/Swagger spec discovery (`/openapi.json`, `/docs`, `/swagger.json`)
- Auth header enumeration: missing auth, JWT none-alg, API key in URL
- CORS misconfiguration: wildcard + credentialed, null origin reflection
- Rate limit absence: 50 rapid requests, check for 429
- Mass assignment: POST with extra fields, check if reflected
- IDOR: replace numeric IDs with +1/-1, check status codes
- Security headers audit: CSP, X-Frame-Options, HSTS

Wrap `nuclei` as subprocess for CVE template matching if binary is present
(graceful skip if not installed).

### Subagent 2C — GraphQL scanner
**File:** `dolphin_pen/modules/graphql.py`

- Detect GraphQL endpoint (`/graphql`, `/api/graphql`, query param)
- Introspection enabled check
- Field suggestion leak (typo a field name, check "Did you mean")
- Query depth DoS: send deeply nested query (depth 15), measure response
- Batching abuse: send array of 50 queries
- Mutation without auth: attempt common mutations unauthenticated
- Use `gql` library for query construction

### Subagent 2D — WebSocket & gRPC scanner
**File:** `dolphin_pen/modules/ws_grpc.py`

WebSocket:
- Upgrade attempt without `Origin` header
- Upgrade with mismatched `Origin` (should reject, check if it doesn't)
- Message injection: send `{"admin": true}` and `<script>` payloads
- Use `websockets` library

gRPC:
- Server reflection enabled check (`grpcurl` subprocess or `grpc` library)
- List services, methods via reflection
- Unauthenticated call attempt on each discovered method
- Oversized payload: send 10MB message, check for crash/error
- Use `grpcio` library

### Subagent 2E — Web app scanner
**File:** `dolphin_pen/modules/webapp.py`

Drive OWASP ZAP in headless daemon mode via its REST API (`python-owasp-zap-v2.4`):
- Spider the target
- Active scan (XSS, SQLi, path traversal)
- Parse alerts into `RawFinding` objects mapped to OWASP Top 10
- Graceful skip with warning if ZAP not installed

Also implement header-level checks without ZAP (always run):
- Clickjacking (missing X-Frame-Options / CSP frame-ancestors)
- MIME sniffing (missing X-Content-Type-Options)
- Referrer leakage (Referrer-Policy)

---

## Wave 3 — exploit modules (4 parallel subagents)

All extend `Exploit` from Wave 1B. Set `safe_to_auto = True` only when
the exploit makes no writes and sends no real credentials.

### Subagent 3A — SQLi prober
**File:** `dolphin_pen/exploits/sqli.py`
- Programmatic `sqlmap` wrapper (subprocess) for detection only
- `--technique=B --level=1 --risk=1 --batch --no-cast` — boolean blind only
- `safe_to_auto = True` (detection, no dump)
- Parse sqlmap output into `ExploitResult`

### Subagent 3B — IDOR / BOLA
**File:** `dolphin_pen/exploits/idor.py`
- For each endpoint with numeric/uuid path param, iterate IDs ±5
- Compare response bodies for cross-user data
- `safe_to_auto = True` (read-only GETs)
- Heuristic: flag if response 200 and body differs from own-resource shape

### Subagent 3C — SSRF prober
**File:** `dolphin_pen/exploits/ssrf.py`
- Inject `http://127.0.0.1:<port>` into URL/body params
- Only probe ports from the port scan results (already known open)
- `safe_to_auto = True` (no exfil, probes only known-open internal ports)
- Use `httpx` with short timeout; detect via response time delta or error type

### Subagent 3D — Auth bypass
**File:** `dolphin_pen/exploits/auth_bypass.py`
- JWT none algorithm: re-sign token with `alg: none`
- JWT secret brute: try top-20 common secrets via `python-jose`
- Default credentials: try `admin:admin`, `admin:password`, `root:root`
  against detected login endpoints
- `safe_to_auto = False` for default creds (sends real auth requests)
  `safe_to_auto = True` for JWT manipulation (no real creds)

---

## Wave 4 — orchestrator & report (2 parallel subagents)

### Subagent 4A — scan orchestrator
**File:** `dolphin_pen/engine/orchestrator.py`

```python
class ScanOrchestrator:
    async def run(self, target: Target, config: ScanConfig) -> ScanSession:
        # 1. Port scan → discover services
        # 2. Fan out scanner modules via asyncio.gather
        # 3. For each RawFinding, score CVSS, decide safe_to_auto
        # 4. If exploit.safe_to_auto and config.exploit != NONE: run exploit
        # 5. If not safe_to_auto: store with manual_confirm flag
        # 6. Persist all findings to DB
        # 7. Return completed ScanSession
```

Implement `ScopeGuard`: reject any target not in `127.0.0.0/8` or `::1`.
Implement `RateLimiter`: token bucket, default 10 req/s, configurable.
Wire up `rich.Live` progress display during scan.

### Subagent 4B — report renderer
**File:** `dolphin_pen/report/renderer.py`

Three output formats from a `ScanSession`:

**JSON**: full structured findings dump, machine-readable.

**Markdown**: executive summary, severity breakdown table, per-finding
sections with: title, severity badge, CVSS, affected endpoint, evidence
snippet, remediation steps.

**HTML**: single-file self-contained report with a severity donut chart
(Chart.js from CDN), a sortable findings table, and collapsible evidence
blocks. No external runtime dependencies.

---

## Wave 5 — integration & polish (you, the orchestrator)

1. Wire CLI `scan` command to `ScanOrchestrator.run()`.
2. Wire CLI `report` command to `renderer.py`.
3. Write an end-to-end integration test:
   - Spin up a deliberately vulnerable `Flask` app (fixture in `tests/fixtures/vuln_app.py`)
   - Run `dolphin-pen scan --target localhost:5000 --exploit auto`
   - Assert: session created, ≥1 finding, report renders without error
4. Run `ruff check .` and `mypy --strict dolphin_pen/` — fix all errors.
5. Write `README.md` with install, quickstart, and module table.
6. Commit as "feat: complete dolphin-pen v0.1".

---

## Cross-cutting rules for all subagents

- Read `SKILLS.md` before writing any code.
- Every public function and class needs a docstring.
- Every module needs a `__all__`.
- No hardcoded paths — use `pathlib.Path` throughout.
- All network I/O must be `async` / `await`.
- Catch `ConnectionRefusedError` and `asyncio.TimeoutError` gracefully —
  a refused connection is a scan result, not a crash.
- Never target anything outside `127.0.0.0/8` or `::1` — enforce in
  `ScopeGuard`, raise `OutOfScopeError` otherwise.
- Log with `structlog` at DEBUG level; surface only findings to stdout.
