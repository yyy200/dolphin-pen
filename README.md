# localscan

![localscan logo](logo.png)

A developer-facing CLI pen-testing tool. Scans services running on localhost,
auto-exploits where safe, and produces a structured report of findings.

> **Scope guard**: all targets must be within `127.0.0.0/8` or `::1`.
> Any attempt to scan an external address raises `OutOfScopeError` before
> a single packet is sent.

---

## Install

```bash
pip install -e ".[dev]"
```

Python 3.11+ required. External tools are optional — each falls back to an
INFO finding if not on `$PATH`: `nmap`, `sqlmap`, `grpcurl`, `nuclei`, ZAP.

---

## Quickstart

```bash
# Scan all detectable services
localscan scan --target localhost:3000

# Only run specific modules
localscan scan --target localhost:3000 --modules http,graphql

# Control exploit behaviour
localscan scan --target localhost:3000 --exploit auto     # default — safe exploits only
localscan scan --target localhost:3000 --exploit manual   # prompt before each exploit
localscan scan --target localhost:3000 --exploit none     # detect only, no exploitation

# Choose output format
localscan scan --target localhost:3000 --out json
localscan scan --target localhost:3000 --out md   > report.md
localscan scan --target localhost:3000 --out html > report.html

# Re-render a past session
localscan list
localscan report --session <uuid> --out html > report.html
```

---

## Module table

| Module  | Protocol   | Key checks                                              |
|---------|------------|---------------------------------------------------------|
| port    | TCP        | Open ports, service banner, version fingerprint, nmap  |
| http    | HTTP/HTTPS | Auth headers, JWT none-alg, CORS, rate limit, IDOR,    |
|         |            | mass assignment, security headers, nuclei              |
| graphql | HTTP       | Introspection, field suggestions, depth DoS, batching, |
|         |            | unauthenticated mutations                              |
| ws      | WebSocket  | Origin check bypass, message injection                 |
| grpc    | gRPC/h2    | Reflection, unauthenticated methods, oversized payload |
| webapp  | HTTP       | Clickjacking, MIME sniffing, referrer policy, ZAP scan |

---

## Exploit table

| Exploit       | safe_to_auto | What it does                                  |
|---------------|:------------:|-----------------------------------------------|
| sqli          | ✓            | Boolean-blind detection via sqlmap (read-only)|
| idor          | ✓            | Read-only ID enumeration across path templates|
| ssrf          | ✓            | Timing-delta probe against known internal ports|
| jwt_none      | ✓            | Re-signs captured token with alg:none         |
| jwt_brute     | ✓            | Tries top-20 common HMAC secrets              |
| default_creds | ✗            | Sends real auth requests — manual mode only   |

---

## Development

```bash
make install          # pip install -e .[dev]
make test             # unit tests (no network)
make test-integration # requires LOCALSCAN_RUN_INTEGRATION=1 + vuln_app
make lint             # ruff + mypy --strict
```

### Environment variables

| Variable        | Default                   | Purpose                        |
|-----------------|---------------------------|--------------------------------|
| LOCALSCAN_DB    | `~/.localscan/db.sqlite`  | SQLite database path           |
| LOCALSCAN_RATE  | `10`                      | Requests/sec rate limit        |
| LOCALSCAN_ZAP   | `http://localhost:8080`   | OWASP ZAP API base URL         |
| LOCALSCAN_DEBUG | `0`                       | Set `1` for structlog DEBUG    |

---

## Architecture

```
localscan/
├── cli/        Typer app + Rich output helpers
├── engine/     ScanOrchestrator, ScopeGuard, RateLimiter
├── modules/    Scanner subclasses (one file per protocol)
├── exploits/   Exploit subclasses (one file per class)
├── store/      SQLAlchemy 2 ORM models + session factory
└── report/     JSON / Markdown / HTML renderers
```

All network I/O is `asyncio` + `httpx.AsyncClient`. The scope guard is
checked before any I/O. Exploits set `safe_to_auto = True` only if they
make zero writes, send zero real credentials, and exfil nothing.
