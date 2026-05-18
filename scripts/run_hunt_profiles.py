#!/usr/bin/env python3
"""Host-side helper for resource-aware hunt execution.

The backend only calculates the required Docker Compose profiles. This script is
the opt-in host tool that can start those profiles, trigger a hunt, and stop the
started services without removing volumes.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def _api_request(method: str, api_url: str, path: str, token: str | None) -> Any:
    url = f"{api_url.rstrip('/')}{path}"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, method=method, headers=headers)
    try:
        with urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"{method} {url} failed with HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise SystemExit(f"{method} {url} failed: {exc.reason}") from exc
    return json.loads(body) if body else {}


def _docker_compose(args: list[str]) -> None:
    print("+ docker compose " + " ".join(args))
    subprocess.run(["docker", "compose", *args], check=True)


def _start_profiles(profiles: list[str]) -> None:
    if not profiles:
        print("[hunt-profiles] No Docker Compose profiles are required.")
        return
    compose_args: list[str] = []
    for profile in profiles:
        compose_args.extend(["--profile", profile])
    compose_args.extend(["up", "-d"])
    _docker_compose(compose_args)


def _stop_services(services: list[str]) -> None:
    if not services:
        print("[hunt-profiles] No profile services were listed for auto-down.")
        return
    _docker_compose(["stop", *services])


def _print_json(title: str, payload: Any) -> None:
    print(f"\n== {title} ==")
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Plan and optionally run HUNTER hunt Docker Compose profiles.")
    parser.add_argument("--hunt-id", required=True, help="Hunting job UUID.")
    parser.add_argument("--api-url", default=os.environ.get("HUNTER_API_URL", "http://localhost:8000"))
    parser.add_argument("--token", default=os.environ.get("HUNTER_TOKEN"), help="Admin JWT. Defaults to HUNTER_TOKEN.")
    parser.add_argument("--plan-only", action="store_true", help="Fetch and print the execution plan only.")
    parser.add_argument("--auto-up", action="store_true", help="Start required Compose profiles with docker compose up -d.")
    parser.add_argument("--run", action="store_true", help="Trigger /admin/hunts/{hunt_id}/run after optional auto-up.")
    parser.add_argument("--auto-down", action="store_true", help="Stop required profile services after the run request.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    plan = _api_request("GET", args.api_url, f"/admin/hunts/{args.hunt_id}/execution-plan", args.token)
    _print_json("execution plan", plan)

    if args.plan_only or not (args.auto_up or args.run or args.auto_down):
        return 0

    profiles = list(plan.get("required_profiles") or [])
    services = list(plan.get("required_services") or [])

    if args.auto_up:
        _start_profiles(profiles)
        preflight = _api_request("POST", args.api_url, f"/admin/hunts/{args.hunt_id}/preflight", args.token)
        _print_json("preflight", preflight)
        if preflight.get("status") == "blocked" or preflight.get("can_run") is False:
            raise SystemExit("Preflight is blocked; not triggering the hunt.")

    if args.run:
        result = _api_request("POST", args.api_url, f"/admin/hunts/{args.hunt_id}/run", args.token)
        _print_json("run", result)

    if args.auto_down:
        _stop_services(services)

    return 0


if __name__ == "__main__":
    sys.exit(main())
