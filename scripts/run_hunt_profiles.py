#!/usr/bin/env python3
"""Host-side helper for planning and running hunt runtime profiles.

This script is intentionally import-safe: it only talks to the API or Docker
Compose from `main()`. The backend must not import or execute it.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen


DEFAULT_API_BASE = "http://localhost:8000"


def _request_json(method: str, url: str, token: str) -> dict[str, Any]:
    request = Request(
        url,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=30) as response:  # noqa: S310 - operator-supplied local URL
            body = response.read().decode("utf-8")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {url} failed with HTTP {exc.code}: {detail}") from exc
    return json.loads(body) if body else {}


def _compose(args: list[str]) -> None:
    subprocess.run(["docker", "compose", *args], check=True)  # noqa: S603,S607


def _required_services(preflight: dict[str, Any]) -> list[str]:
    plan = preflight.get("execution_plan") or {}
    services = plan.get("required_services") or preflight.get("required_services") or []
    return [str(service) for service in services if str(service).strip()]


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Plan or run a hunt with required Docker Compose profiles.")
    parser.add_argument("--hunt-id", required=True, help="Hunting job UUID.")
    parser.add_argument("--token", required=True, help="Admin bearer token for the HUNTER API.")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help=f"API base URL (default: {DEFAULT_API_BASE}).")
    parser.add_argument("--plan-only", action="store_true", help="Print preflight and exit.")
    parser.add_argument("--auto-up", action="store_true", help="Start required Compose services before running.")
    parser.add_argument("--run", action="store_true", help="Dispatch the hunt through the API.")
    parser.add_argument("--auto-down", action="store_true", help="Stop required services after dispatch.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    api_base = args.api_base.rstrip("/")
    preflight = _request_json("POST", f"{api_base}/admin/hunts/{args.hunt_id}/preflight", args.token)
    _print_json(preflight)

    if args.plan_only and not args.run:
        return 0

    if not preflight.get("can_run"):
        return 2

    services = _required_services(preflight)
    try:
        if args.auto_up and services:
            _compose(["up", "-d", *services])
        if args.run:
            result = _request_json("POST", f"{api_base}/admin/hunts/{args.hunt_id}/run", args.token)
            _print_json(result)
    finally:
        if args.auto_down and services:
            _compose(["stop", *services])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
