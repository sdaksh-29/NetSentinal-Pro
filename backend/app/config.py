"""
NetSentinel Pro — configuration.

All runtime configuration comes from environment variables (optionally loaded
from a ``.env`` file in the project root or the ``backend`` folder).  Nothing
secret is hard-coded; defaults are safe for a local, single-user demo:

* the API binds to ``127.0.0.1`` (localhost only),
* CORS only allows the local Vite dev server,
* the legacy ``/inject`` endpoint only accepts loopback clients.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BACKEND_DIR.parent

APP_NAME = "NetSentinel Pro"
APP_VERSION = "2.0.0"


def _load_dotenv(path: Path) -> None:
    """Tiny ``.env`` loader (``KEY=VALUE`` per line). Real environment variables win."""
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.lower().startswith("export "):
            key = key[7:].strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    return value.strip() if value and value.strip() else default


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: list[str]) -> list[str]:
    value = os.environ.get(name)
    if not value:
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


def _resolve_path(value: str | Path, base: Path) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    return path.resolve()


@dataclass(frozen=True)
class Settings:
    """Immutable process configuration (see ``.env.example``)."""

    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: Path = field(default_factory=lambda: BACKEND_DIR / "data")
    db_path: Path = field(default_factory=lambda: BACKEND_DIR / "data" / "netsentinel.db")
    reports_dir: Path = field(default_factory=lambda: BACKEND_DIR / "data" / "reports")
    log_dir: Path = field(default_factory=lambda: BACKEND_DIR / "logs")
    log_level: str = "INFO"
    cors_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    )
    operator_name: str = "Operator"
    allow_remote_inject: bool = False
    serve_frontend: bool = True
    frontend_dist: Path = field(default_factory=lambda: PROJECT_DIR / "frontend" / "dist")
    enable_background_tasks: bool = True

    @property
    def app_name(self) -> str:
        return APP_NAME

    @property
    def version(self) -> str:
        return APP_VERSION


def load_settings(**overrides) -> Settings:
    """Build :class:`Settings` from the environment (``overrides`` win; used by tests)."""
    _load_dotenv(PROJECT_DIR / ".env")
    _load_dotenv(BACKEND_DIR / ".env")

    data_dir = _resolve_path(_env_str("NETSENTINEL_DATA_DIR", "data"), BACKEND_DIR)
    values = dict(
        host=_env_str("NETSENTINEL_HOST", "127.0.0.1"),
        port=_env_int("NETSENTINEL_PORT", 8000, 1, 65535),
        data_dir=data_dir,
        db_path=_resolve_path(_env_str("NETSENTINEL_DB_PATH", str(data_dir / "netsentinel.db")), BACKEND_DIR),
        reports_dir=_resolve_path(_env_str("NETSENTINEL_REPORTS_DIR", str(data_dir / "reports")), BACKEND_DIR),
        log_dir=_resolve_path(_env_str("NETSENTINEL_LOG_DIR", "logs"), BACKEND_DIR),
        log_level=_env_str("NETSENTINEL_LOG_LEVEL", "INFO").upper(),
        cors_origins=tuple(
            _env_list(
                "NETSENTINEL_CORS_ORIGINS",
                [
                    "http://localhost:5173",
                    "http://127.0.0.1:5173",
                    "http://localhost:8000",
                    "http://127.0.0.1:8000",
                ],
            )
        ),
        operator_name=_env_str("NETSENTINEL_OPERATOR", "Operator")[:40],
        allow_remote_inject=_env_bool("NETSENTINEL_ALLOW_REMOTE_INJECT", False),
        serve_frontend=_env_bool("NETSENTINEL_SERVE_FRONTEND", True),
        frontend_dist=_resolve_path(_env_str("NETSENTINEL_FRONTEND_DIST", str(PROJECT_DIR / "frontend" / "dist")), BACKEND_DIR),
    )
    values.update(overrides)
    if "*" in values["cors_origins"]:
        # A wildcard origin together with credentials is unsafe; refuse it.
        values["cors_origins"] = tuple(o for o in values["cors_origins"] if o != "*")
    return Settings(**values)
