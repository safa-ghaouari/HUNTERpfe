#!/usr/bin/env python3
"""Read-only HUNTER backend preflight checks.

This script does not start services, run Docker, run migrations, or modify
files. It checks configuration names and local project structure, then exits
non-zero only for critical missing core settings.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"

CRITICAL_GROUPS = {
    "database": ("DATABASE_URL",),
    "jwt_secret": ("SECRET_KEY", "JWT_SECRET_KEY", "JWT_SECRET"),
    "access_token_expiry": ("ACCESS_TOKEN_EXPIRE_MINUTES",),
}

OPTIONAL_GROUPS = {
    "redis": ("REDIS_URL",),
    "celery_broker": ("CELERY_BROKER_URL", "REDIS_URL"),
    "celery_result_backend": ("CELERY_RESULT_BACKEND", "REDIS_URL"),
    "vault": ("VAULT_ADDR", "VAULT_TOKEN"),
    "minio": ("MINIO_ENDPOINT", "MINIO_BUCKET"),
    "elasticsearch": ("ELASTICSEARCH_URL", "ELASTICSEARCH_ENABLED"),
    "misp": ("MISP_URL", "MISP_KEY", "MISP_API_KEY"),
    "opencti": ("OPENCTI_URL", "OPENCTI_TOKEN"),
    "secureworks": ("SECUREWORKS_ENABLED", "SECUREWORKS_CLIENT_ID", "SECUREWORKS_CLIENT_SECRET"),
    "openvas": ("OPENVAS_ENABLED", "OPENVAS_URL", "OPENVAS_USERNAME", "OPENVAS_PASSWORD"),
    "thehive": ("THEHIVE_ENABLED", "THEHIVE_URL", "THEHIVE_API_KEY"),
    "cortex": ("CORTEX_ENABLED", "CORTEX_URL"),
    "ollama": ("OLLAMA_URL",),
    "wireguard": ("WIREGUARD_ENABLED", "WIREGUARD_SERVER_PUBLIC_KEY"),
}


def _load_env_names() -> set[str]:
    names = {name for name, value in os.environ.items() if value not in {None, ""}}
    if not ENV_FILE.exists():
        return names
    for raw_line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        if name.strip() and value.strip():
            names.add(name.strip())
    return names


def _has_any(names: set[str], candidates: tuple[str, ...]) -> bool:
    return any(candidate in names for candidate in candidates)


def _print_status(kind: str, name: str, status: str, detail: str) -> None:
    print(f"[{kind}] {name}: {status} - {detail}")


def main() -> int:
    names = _load_env_names()
    failures = 0

    _print_status("info", "project_root", "ok", str(ROOT))
    _print_status("info", ".env", "present" if ENV_FILE.exists() else "missing", "values are not printed")

    for group, variables in CRITICAL_GROUPS.items():
        if _has_any(names, variables):
            _print_status("core", group, "ok", f"configured via one of: {', '.join(variables)}")
        else:
            failures += 1
            _print_status("core", group, "missing", f"add one of: {', '.join(variables)}")

    migrations_dir = ROOT / "backend" / "db" / "migrations" / "versions"
    if migrations_dir.exists() and any(migrations_dir.glob("*.py")):
        _print_status("core", "migrations", "ok", "migration files are present")
    else:
        failures += 1
        _print_status("core", "migrations", "missing", "backend/db/migrations/versions has no migration files")

    for path in (ROOT / "backend" / "main.py", ROOT / "backend" / "config.py"):
        if path.exists():
            _print_status("core", path.name, "ok", "file exists")
        else:
            failures += 1
            _print_status("core", path.name, "missing", "required backend file is missing")

    for group, variables in OPTIONAL_GROUPS.items():
        if _has_any(names, variables):
            _print_status("optional", group, "configured", f"detected one of: {', '.join(variables)}")
        else:
            _print_status("optional", group, "warning", f"not detected; feature should report disabled/misconfigured when used")

    admin_bootstrap = ("BOOTSTRAP_ADMIN_EMAIL", "BOOTSTRAP_ADMIN_PASSWORD")
    if all(name in names for name in admin_bootstrap):
        _print_status("optional", "admin_bootstrap", "configured", "bootstrap variable names are present")
    else:
        _print_status("optional", "admin_bootstrap", "warning", "bootstrap admin variables are incomplete")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
