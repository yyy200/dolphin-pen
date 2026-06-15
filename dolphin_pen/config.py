"""Persistent configuration store for dolphin_pen.

Configuration values are resolved with the precedence:

1. Process environment variable (highest).
2. The on-disk config file (``~/.dolphin-pen/config.json`` by default,
   overridable with ``DOLPHIN_PEN_CONFIG``).
3. The built-in default.

The ``dolphin-pen config --set KEY=VALUE`` command writes to the config file
so settings survive across invocations without exporting environment
variables.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import structlog

__all__ = [
    "CONFIG_KEYS",
    "DEFAULTS",
    "config_path",
    "load_config",
    "set_config",
    "get_config",
    "parse_set_arg",
]

log = structlog.get_logger(__name__)

# Recognised configuration keys and their built-in defaults.
DEFAULTS: dict[str, str] = {
    "DOLPHIN_PEN_DB": "~/.dolphin-pen/db.sqlite",
    "DOLPHIN_PEN_RATE": "10",
    "DOLPHIN_PEN_ZAP": "http://localhost:8080",
    "DOLPHIN_PEN_DEBUG": "0",
}

CONFIG_KEYS: frozenset[str] = frozenset(DEFAULTS)

_DEFAULT_CONFIG_PATH = Path.home() / ".dolphin-pen" / "config.json"


def config_path() -> Path:
    """Return the config file path, honouring ``DOLPHIN_PEN_CONFIG``."""
    override = os.environ.get("DOLPHIN_PEN_CONFIG")
    return Path(override).expanduser() if override else _DEFAULT_CONFIG_PATH


def load_config() -> dict[str, str]:
    """Load persisted config values from disk.

    Returns:
        A dict of stored ``KEY -> VALUE`` pairs.  Returns an empty dict when no
        config file exists or the file is unreadable/corrupt (a corrupt file is
        logged at WARNING level, never raised).
    """
    path = config_path()
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("config.load_failed", path=str(path), error=str(exc))
        return {}
    if not isinstance(raw, dict):
        log.warning("config.load_malformed", path=str(path))
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def set_config(key: str, value: str) -> None:
    """Persist ``key = value`` to the config file.

    Args:
        key: One of :data:`CONFIG_KEYS`.
        value: The value to store.

    Raises:
        ValueError: If *key* is not a recognised configuration key.
    """
    if key not in CONFIG_KEYS:
        raise ValueError(
            f"Unknown config key {key!r}. Valid keys: "
            f"{', '.join(sorted(CONFIG_KEYS))}"
        )
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = load_config()
    data[key] = value
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    log.debug("config.set", key=key, path=str(path))


def get_config(key: str, default: str | None = None) -> str | None:
    """Resolve *key* using env > file > built-in default > *default*.

    Args:
        key: The configuration key to resolve.
        default: Fallback returned when the key is set nowhere and has no
            built-in default.

    Returns:
        The resolved string value, or *default* when unresolved.
    """
    env_val = os.environ.get(key)
    if env_val is not None:
        return env_val
    file_val = load_config().get(key)
    if file_val is not None:
        return file_val
    return DEFAULTS.get(key, default)


def parse_set_arg(arg: str) -> tuple[str, str]:
    """Parse a ``KEY=VALUE`` string into a ``(key, value)`` tuple.

    Args:
        arg: The raw ``--set`` argument.

    Returns:
        A ``(key, value)`` tuple with surrounding whitespace stripped.

    Raises:
        ValueError: If *arg* does not contain ``=`` or has an empty key.
    """
    if "=" not in arg:
        raise ValueError(
            f"Invalid --set value {arg!r}; expected KEY=VALUE (e.g. DOLPHIN_PEN_RATE=5)"
        )
    key, value = arg.split("=", 1)
    key = key.strip()
    if not key:
        raise ValueError(f"Invalid --set value {arg!r}; key must not be empty")
    return key, value.strip()
