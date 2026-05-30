# PROJECT.md — dolphin_pen product spec

## Purpose

`dolphin-pen` is a developer-facing CLI pen-testing tool. It targets
services on localhost, auto-exploits where safe, and produces a
structured report of findings. It is not a production network scanner —
it is a "scan before you ship" tool for developers.

---

## CLI surface

```bash
# Scan all detectable services on a host:port
dolphin-pen scan --target localhost:3000

# Scan only specific modules
dolphin-pen scan --target localhost:3000 --modules http,graphql

# Control exploit behaviour
dolphin-pen scan --target localhost:3000 --exploit auto     # default
dolphin-pen scan --target localhost:3000 --exploit manual   # prompt per finding
dolphin-pen scan --target localhost:3000 --exploit none     # detect only

# Set request rate
dolphin-pen scan --target localhost:3000 --rate-limit 5

# Output formats
dolphin-pen scan --target localhost:3000 --out json
dolphin-pen scan --target localhost:3000 --out md > report.md
dolphin-pen scan --target localhost:3000 --out html > report.html

# Reporting on past sessions
dolphin-pen list                          # all sessions
dolphin-pen report --session <uuid>       # re-render a past session
dolphin-pen report --session <uuid> --out html > report.html
```

---

## Scan output (terminal)

```
dolphin-pen v0.1  target: localhost:3000
────────────────────────────────────────
[■■■■■■■■░░] port scan       done — 3 services
[■■■■■■░░░░] http/rest       scanning...
[■■■■■■■■■■] graphql         done — 2 findings
...

Findings
────────────────────────────────────────
CRITICAL  [EXPLOITED]  JWT none-algorithm accepted
HIGH      [FLAGGED]    Introspection enabled in GraphQL
HIGH      [EXPLOITED]  IDOR on /api/users/{id}
MEDIUM    [EXPLOITED]  Missing rate limiting on /auth/login
LOW       [INFO]       X-Frame-Options header absent

5 findings · 3 exploited · 1 flagged for manual review
Report written to: ~/.dolphin-pen/sessions/<uuid>/report.md
```

---

## Module table

| Module  | Protocol    | Key checks                                    |
|---------|-------------|-----------------------------------------------|
| port    | TCP         | Open ports, service banner, version           |
| http    | HTTP/HTTPS  | Auth, CORS, IDOR, rate limit, mass assignment |
| graphql | HTTP        | Introspection, depth DoS, batching, mutations |
| ws      | WebSocket   | Origin check, message injection               |
| grpc    | gRPC/h2     | Reflection, unauth methods, payload size      |
| webapp  | HTTP        | XSS, SQLi, clickjacking, MIME, headers        |

---

## Exploit table

| Exploit      | safe_to_auto | What it does                              |
|--------------|-------------|-------------------------------------------|
| sqli         | True         | Boolean-blind detection only (sqlmap)     |
| idor         | True         | Read-only ID enumeration                  |
| ssrf         | True         | Probes known-open internal ports only     |
| jwt_none     | True         | Re-signs token with alg:none              |
| jwt_brute    | True         | Tries top-20 common HMAC secrets          |
| default_creds| False        | Sends real auth requests → manual only    |

---

## Directory structure

```
dolphin_pen/
├── __init__.py
├── cli/
│   ├── __init__.py
│   ├── main.py          # Typer app, all subcommands
│   └── output.py        # Rich helpers: tables, progress, badges
├── engine/
│   ├── __init__.py
│   ├── orchestrator.py  # ScanOrchestrator, ScopeGuard, RateLimiter
│   └── fingerprint.py   # Banner grab, tech stack heuristics
├── modules/
│   ├── __init__.py
│   ├── base.py          # Scanner ABC + shared dataclasses
│   ├── port.py
│   ├── http_api.py
│   ├── graphql.py
│   ├── ws_grpc.py
│   └── webapp.py
├── exploits/
│   ├── __init__.py
│   ├── base.py          # Exploit ABC + RiskClass + ExploitResult
│   ├── sqli.py
│   ├── idor.py
│   ├── ssrf.py
│   └── auth_bypass.py
├── store/
│   ├── __init__.py
│   ├── models.py        # SQLAlchemy ORM models
│   └── db.py            # Engine, session factory, migrations helper
└── report/
    ├── __init__.py
    └── renderer.py      # JSON / Markdown / HTML renderers

tests/
├── conftest.py
├── fixtures/
│   └── vuln_app.py      # Deliberately vulnerable Flask app for integration tests
├── unit/
│   ├── test_models.py
│   ├── test_base.py
│   ├── test_cli.py
│   └── test_report.py
└── integration/
    └── test_full_scan.py

pyproject.toml
Makefile
README.md
alembic.ini
alembic/
└── versions/
```

---

## Deliberately vulnerable fixture app (tests/fixtures/vuln_app.py)

The fixture app must expose:
- `GET /api/users/<int:id>` — no auth, returns user data (IDOR)
- `POST /auth/login` — no rate limit, accepts `admin:admin`
- `GET /graphql` — introspection enabled
- `POST /api/items` — accepts extra fields (mass assignment)
- `GET /api/redirect?url=` — open SSRF
- JWT-protected route that accepts `alg: none`
- WebSocket at `/ws` — no origin check

---

## Findings DB schema (conceptual)

```
scan_sessions
  id          TEXT PRIMARY KEY  (uuid4)
  target      TEXT
  started_at  DATETIME
  finished_at DATETIME
  status      TEXT  (running | complete | error)

findings
  id           TEXT PRIMARY KEY
  session_id   TEXT REFERENCES scan_sessions(id)
  module       TEXT
  title        TEXT
  severity     TEXT
  cvss         REAL
  description  TEXT
  evidence     TEXT  (JSON)
  exploited    BOOLEAN
  safe_to_auto BOOLEAN
  remediation  TEXT

exploit_attempts
  id           TEXT PRIMARY KEY
  finding_id   TEXT REFERENCES findings(id)
  exploit_class TEXT
  outcome      TEXT  (success | fail | error)
  output       TEXT
  timestamp    DATETIME
```

---

## Threat model / what dolphin_pen is NOT

- Not a production network scanner (no CIDR ranges, no external targets)
- Not a compliance tool (no PCI/SOC reporting)
- Not a WAF bypass tool (no evasion techniques)
- Not a payload delivery tool (no reverse shells, no real data exfil)

If a user attempts to target a non-localhost address, `ScopeGuard`
raises `OutOfScopeError` and the scan aborts before any packet is sent.
