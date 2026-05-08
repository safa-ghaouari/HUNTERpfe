#!/usr/bin/env python3
"""Host-side helper for resource-aware hunt execution.

This script is intentionally outside FastAPI. It may call Docker Compose only
when an operator explicitly runs it with --auto-up or --auto-down.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


TERMINAL_STATUSES = {"success", "failed", "cancelled"}


class ApiError(RuntimeError):
    pass


def _api_url(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def _request_json(base_url: str, path: str, *, token: str, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(
        _api_url(base_url, path),
        data=data,
        method=method,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            payload = response.read().decode("utf-8")
            return json.loads(payload) if payload else {}
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise ApiError(f"Backend returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise ApiError(f"Backend is not reachable: {exc.reason}") from exc


def _compose_base_command(profiles: list[str]) -> list[str]:
    command = ["docker", "compose"]
    for profile in profiles:
        command.extend(["--profile", profile])
    return command


def _run_command(command: list[str]) -> None:
    print("+", " ".join(command))
    subprocess.run(command, check=True)


def _print_plan(plan: dict[str, Any]) -> None:
    print(json.dumps({
        "hunt_id": plan.get("hunt_id"),
        "client_id": plan.get("client_id"),
        "required_profiles": plan.get("required_profiles", []),
        "required_services": plan.get("required_services", []),
        "optional_profiles": plan.get("optional_profiles", []),
        "estimated_weight": plan.get("estimated_weight"),
        "can_run_with_core_only": plan.get("can_run_with_core_only"),
        "warnings": plan.get("warnings", []),
        "reasons": plan.get("reasons", []),
    }, indent=2))


def _wait_for_preflight(base_url: str, hunt_id: str, token: str, timeout_seconds: int) -> dict[str, Any]:
    deadline = time.time() + timeout_seconds
    last_preflight: dict[str, Any] = {}
    while time.time() < deadline:
        last_preflight = _request_json(base_url, f"/admin/hunts/{hunt_id}/preflight", token=token, method="POST")
        print(f"preflight: {last_preflight.get('status')} can_run={last_preflight.get('can_run')}")
        if last_preflight.get("can_run"):
            return last_preflight
        time.sleep(5)
    return last_preflight


def _poll_hunt(base_url: str, hunt_id: str, token: str, interval_seconds: int) -> dict[str, Any]:
    while True:
        hunt = _request_json(base_url, f"/admin/hunts/{hunt_id}", token=token)
        status = str(hunt.get("status") or "unknown")
        print(f"hunt {hunt_id}: {status}")
        if status in TERMINAL_STATUSES:
            return hunt
        time.sleep(interval_seconds)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Plan and optionally run Docker Compose profiles for a HUNTER hunt.")
    parser.add_argument("--hunt-id", required=True, help="Hunting job UUID.")
    parser.add_argument("--backend-url", default="http://localhost:8000", help="Backend base URL.")
    parser.add_argument("--token", default=os.environ.get("HUNTER_TOKEN"), help="Bearer token. May also use HUNTER_TOKEN.")
    parser.add_argument("--plan-only", action="store_true", help="Only show the execution plan.")
    parser.add_argument("--auto-up", action="store_true", help="Run docker compose up -d for required profiles.")
    parser.add_argument("--run", action="store_true", help="Call the backend hunt run route after preflight.")
    parser.add_argument("--auto-down", action="store_true", help="Stop required profile services after completion.")
    parser.add_argument("--wait-seconds", type=int, default=120, help="How long to wait for preflight readiness.")
    parser.add_argument("--poll-seconds", type=int, default=10, help="Poll interval while a hunt is running.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.token:
        print("A token is required. Pass --token or set HUNTER_TOKEN.", file=sys.stderr)
        return 2

    try:
        plan = _request_json(args.backend_url, f"/admin/hunts/{args.hunt_id}/execution-plan", token=args.token)
        _print_plan(plan)

        profiles = list(plan.get("required_profiles") or [])
        services = list(plan.get("required_services") or [])
        if args.plan_only:
            return 0

        if args.auto_up and profiles:
            _run_command([*_compose_base_command(profiles), "up", "-d"])
        elif profiles:
            print("Required profiles are not started by this script because --auto-up was not provided.")

        preflight = _wait_for_preflight(args.backend_url, args.hunt_id, args.token, args.wait_seconds)
        if not preflight.get("can_run"):
            print("Preflight did not pass. Blocking issues:")
            for item in preflight.get("blocking", []):
                print(f"- {item}")
            return 3

        if args.run:
            _request_json(args.backend_url, f"/admin/hunts/{args.hunt_id}/run", token=args.token, method="POST")
            final_hunt = _poll_hunt(args.backend_url, args.hunt_id, args.token, args.poll_seconds)
            if final_hunt.get("status") != "success":
                return 4

        if args.auto_down and services:
            _run_command(["docker", "compose", "stop", *services])
        return 0
    except (ApiError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
