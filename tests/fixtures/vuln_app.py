"""Deliberately vulnerable Flask application for integration testing.

Exposes intentionally insecure endpoints to exercise dolphin_pen modules.
DO NOT run this outside of a test environment.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from flask import Flask, jsonify, request

__all__ = ["create_app", "run_app", "stop_app"]

_users: dict[int, dict[str, Any]] = {
    1: {"id": 1, "name": "Alice", "email": "alice@example.com", "role": "user"},
    2: {"id": 2, "name": "Bob", "email": "bob@example.com", "role": "admin"},
    3: {"id": 3, "name": "Carol", "email": "carol@example.com", "role": "user"},
}

_items: dict[int, dict[str, Any]] = {
    1: {"id": 1, "name": "Widget", "owner_id": 1},
    2: {"id": 2, "name": "Gadget", "owner_id": 2},
}


def create_app() -> Flask:
    """Create and configure the deliberately vulnerable Flask app."""
    app = Flask(__name__)
    app.config["TESTING"] = True

    # ------------------------------------------------------------------
    # IDOR: no auth, returns any user's data
    # ------------------------------------------------------------------

    @app.get("/api/users/<int:user_id>")
    def get_user(user_id: int) -> Any:
        """Return user data with no authentication — IDOR vulnerability."""
        user = _users.get(user_id)
        if user is None:
            return jsonify({"error": "not found"}), 404
        return jsonify(user)

    # ------------------------------------------------------------------
    # No rate limiting on login endpoint
    # ------------------------------------------------------------------

    @app.post("/auth/login")
    def login() -> Any:
        """Login endpoint with no rate limiting and weak credentials."""
        data = request.get_json(silent=True) or {}
        username = data.get("username", "")
        password = data.get("password", "")
        if username == "admin" and password == "admin":
            import base64
            import json as _json
            header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
            payload_data = {"sub": "admin", "role": "admin", "exp": 9999999999}
            payload = base64.urlsafe_b64encode(
                _json.dumps(payload_data).encode()
            ).rstrip(b"=").decode()
            token = f"{header}.{payload}.fakesignature"
            return jsonify({"token": token, "user": username}), 200
        return jsonify({"error": "invalid credentials"}), 401

    # ------------------------------------------------------------------
    # JWT route that accepts alg:none
    # ------------------------------------------------------------------

    @app.get("/api/users/me")
    def get_me() -> Any:
        """Protected route that accepts JWT with alg:none."""
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "unauthorized"}), 401
        token = auth[7:]
        parts = token.split(".")
        if len(parts) != 3:
            return jsonify({"error": "invalid token"}), 401
        try:
            import base64 as _b64
            header_bytes = parts[0] + "=="
            header = json.loads(_b64.urlsafe_b64decode(header_bytes))
            # VULNERABILITY: accepts alg:none
            if header.get("alg") in ("none", "HS256"):
                payload_bytes = parts[1] + "=="
                payload = json.loads(_b64.urlsafe_b64decode(payload_bytes))
                return jsonify({"user": payload.get("sub", "unknown")}), 200
        except Exception:
            pass
        return jsonify({"error": "invalid token"}), 401

    # ------------------------------------------------------------------
    # GraphQL: introspection enabled
    # ------------------------------------------------------------------

    @app.route("/graphql", methods=["GET", "POST"])
    def graphql() -> Any:
        """GraphQL endpoint with introspection enabled."""
        query_data = request.get_json(silent=True) or {}
        query = query_data.get("query", "")

        if "__schema" in query or "IntrospectionQuery" in query:
            return jsonify({
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "types": [
                            {"name": "Query", "kind": "OBJECT"},
                            {"name": "User", "kind": "OBJECT"},
                            {"name": "String", "kind": "SCALAR"},
                            {"name": "Int", "kind": "SCALAR"},
                        ],
                    }
                }
            })

        if "__typename" in query:
            return jsonify({"data": {"__typename": "Query"}})

        if "usr" in query:
            return jsonify({"errors": [{"message": "Did you mean 'user'?"}]})

        return jsonify({"data": {}})

    # ------------------------------------------------------------------
    # Mass assignment: POST with extra fields reflected
    # ------------------------------------------------------------------

    @app.post("/api/items")
    def create_item() -> Any:
        """Create item — reflects all posted fields (mass assignment)."""
        data = request.get_json(silent=True) or {}
        new_item: dict[str, Any] = {"id": max(_items.keys()) + 1, **data}
        _items[new_item["id"]] = new_item
        return jsonify(new_item), 201

    # ------------------------------------------------------------------
    # SSRF: open redirect via url parameter
    # ------------------------------------------------------------------

    @app.get("/api/redirect")
    def open_redirect() -> Any:
        """Open redirect / SSRF — fetches target URL and returns content."""
        import urllib.request
        url = request.args.get("url", "")
        if not url:
            return jsonify({"error": "url required"}), 400
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310
                content = resp.read(512).decode(errors="replace")
            return jsonify({"content": content}), 200
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    # ------------------------------------------------------------------
    # WebSocket upgrade (no Origin check) — handled at server level;
    # here we just expose an HTTP endpoint to confirm the app is up
    # ------------------------------------------------------------------

    @app.get("/")
    def index() -> Any:
        """Root endpoint — confirms app is running."""
        return jsonify({"service": "vuln_app", "version": "test"}), 200

    return app


# ------------------------------------------------------------------
# Thread-based server helpers for integration tests
# ------------------------------------------------------------------

_server_thread: threading.Thread | None = None
_flask_server: Any = None


def run_app(host: str = "127.0.0.1", port: int = 5000) -> None:
    """Start the vulnerable Flask app in a background thread."""
    global _server_thread, _flask_server
    app = create_app()
    _flask_server = app

    def _serve() -> None:
        app.run(host=host, port=port, use_reloader=False, threaded=True)

    _server_thread = threading.Thread(target=_serve, daemon=True)
    _server_thread.start()
    time.sleep(0.5)


def stop_app() -> None:
    """Stop the background Flask server (daemon thread exits with process)."""
    global _server_thread, _flask_server
    _server_thread = None
    _flask_server = None
