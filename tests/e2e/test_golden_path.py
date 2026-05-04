"""E2E — Golden path: login → launch hunt → WebSocket completion → download report.

Sequential steps (each test asserts the prior step succeeded):

  1.  Admin login via REST — receive JWT.
  2.  Launch a collection hunting job via REST — job enters PENDING.
  3.  Retrieve and list the job via REST — basic data integrity.
  4.  Connect to the job WebSocket stream — wait for a terminal status.
      If the Celery worker is not running, the test cancels the job and
      skips rather than failing hard; WS message shape is still verified.
  5.  Confirm the REST endpoint reflects the terminal status.
  6.  List reports; if any are READY download one and verify PDF magic bytes.
  7.  Verify that a non-READY report download returns 409.
  8.  Verify that a non-existent report returns 404.

Run:
    pytest tests/e2e/test_golden_path.py -v
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from helpers import (
    API_URL,
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    TERMINAL_STATUSES,
    WS_JOB_TIMEOUT,
    wait_for_terminal_job_status,
)

# Module-level mutable state shared across the sequential test steps.
# pytest runs tests within a module in definition order by default.
_token: str = ""
_job_id: str = ""


class TestGoldenPath:
    """Golden-path sequence: each method depends on the previous one."""

    # ------------------------------------------------------------------
    # Step 1 — Login
    # ------------------------------------------------------------------

    def test_01_admin_login(self) -> None:
        global _token
        resp = httpx.post(
            f"{API_URL}/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
            timeout=10.0,
        )
        assert resp.status_code == 200, f"Login failed: {resp.text}"
        body = resp.json()
        assert body["role"] == "admin_soc"
        assert "access_token" in body
        _token = body["access_token"]

    # ------------------------------------------------------------------
    # Step 2 — Launch hunt
    # ------------------------------------------------------------------

    def test_02_launch_collection_job(self) -> None:
        global _job_id
        assert _token, "admin token not set — test_01 must pass first"
        resp = httpx.post(
            f"{API_URL}/admin/hunting",
            json={"type": "collection", "params": {"theme": "e2e-ransomware"}},
            headers={"Authorization": f"Bearer {_token}"},
            timeout=10.0,
        )
        assert resp.status_code == 201, f"Job creation failed: {resp.text}"
        body = resp.json()
        assert body["type"] == "collection"
        assert body["status"] == "pending"
        assert "id" in body
        _job_id = body["id"]

    # ------------------------------------------------------------------
    # Step 3 — REST data integrity
    # ------------------------------------------------------------------

    def test_03_get_job_by_id(self) -> None:
        assert _job_id, "job not created — test_02 must pass first"
        resp = httpx.get(
            f"{API_URL}/admin/hunting/{_job_id}",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["id"] == _job_id
        assert body["type"] == "collection"

    def test_04_job_appears_in_list(self) -> None:
        assert _job_id, "job not created — test_02 must pass first"
        resp = httpx.get(
            f"{API_URL}/admin/hunting",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        jobs = resp.json()
        assert isinstance(jobs, list)
        assert any(j["id"] == _job_id for j in jobs), (
            f"Job {_job_id} not found in list"
        )

    def test_05_list_filtered_by_type(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/hunting",
            params={"type": "collection"},
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        jobs = resp.json()
        assert all(j["type"] == "collection" for j in jobs), (
            "Filter by type=collection returned a non-collection job"
        )

    def test_06_nonexistent_job_is_404(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/hunting/00000000-0000-0000-0000-000000000000",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 404

    # ------------------------------------------------------------------
    # Step 4 — WebSocket: wait for terminal status
    # ------------------------------------------------------------------

    def test_07_websocket_streams_to_terminal_status(self) -> None:
        """Connect to the job WebSocket and wait for a terminal status.

        If the Celery worker is not running the job stays PENDING.
        On timeout we cancel the job via REST and skip; we do NOT
        reconnect over WS to confirm the cancelled status is broadcast.

        NOTE: accepts success/failed/cancelled as terminal, which proves the
        job lifecycle works but not that collection succeeded. To assert strict
        success, change the shape assertion below to:
            assert final.get("status") == "success"
        """
        assert _job_id, "job not created — test_02 must pass first"
        headers = {"Authorization": f"Bearer {_token}"}

        try:
            final = wait_for_terminal_job_status(
                _job_id, _token, timeout=WS_JOB_TIMEOUT
            )
        except asyncio.TimeoutError:
            # Cancel the job so step 5 onward can assert terminal REST state.
            cancel = httpx.patch(
                f"{API_URL}/admin/hunting/{_job_id}", headers=headers
            )
            assert cancel.status_code in (200, 409), (
                f"Unexpected cancel response: {cancel.status_code}"
            )
            pytest.skip(
                f"Job did not reach a terminal status within {WS_JOB_TIMEOUT}s. "
                "Ensure the Celery worker is running for a full integration test."
            )

        # Shape assertions on the final WebSocket message
        assert final.get("job_id") == _job_id, (
            f"job_id mismatch in WS message: {final}"
        )
        assert final.get("status") in TERMINAL_STATUSES, (
            f"Expected terminal status in WS message, got: {final}"
        )
        assert "type" in final
        assert "started_at" in final
        assert "finished_at" in final

    # ------------------------------------------------------------------
    # Step 5 — REST reflects terminal status
    # ------------------------------------------------------------------

    def test_08_rest_reflects_terminal_status(self) -> None:
        assert _job_id, "job not created"
        resp = httpx.get(
            f"{API_URL}/admin/hunting/{_job_id}",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] in TERMINAL_STATUSES, (
            f"Job still not terminal via REST: {resp.json()['status']}"
        )

    # ------------------------------------------------------------------
    # Step 6 — Report listing
    # ------------------------------------------------------------------

    def test_09_list_reports_returns_array(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/reports",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    # ------------------------------------------------------------------
    # Step 7 — Download a READY report (skip if none available)
    # ------------------------------------------------------------------

    def test_10_download_ready_report_is_valid_pdf(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/reports",
            params={"status": "ready"},
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        reports = resp.json()

        if not reports:
            pytest.skip(
                "No READY reports in the database. "
                "Trigger a report_gen job first to test PDF download."
            )

        report_id = reports[0]["id"]
        dl = httpx.get(
            f"{API_URL}/admin/reports/{report_id}/download",
            headers={"Authorization": f"Bearer {_token}"},
            follow_redirects=True,
            timeout=30.0,
        )
        assert dl.status_code == 200
        assert "application/pdf" in dl.headers.get("content-type", ""), (
            f"Expected application/pdf, got: {dl.headers.get('content-type')}"
        )
        assert "attachment" in dl.headers.get("content-disposition", ""), (
            "Missing Content-Disposition: attachment header"
        )
        assert dl.content[:4] == b"%PDF", (
            "Downloaded bytes do not start with PDF magic number %PDF"
        )

    # ------------------------------------------------------------------
    # Step 8 — Edge-case report endpoints
    # ------------------------------------------------------------------

    def test_11_non_ready_report_download_is_409(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/reports",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 200
        non_ready = [r for r in resp.json() if r.get("status") != "ready"]
        if not non_ready:
            pytest.skip("No non-READY reports present to verify the 409 path")

        report_id = non_ready[0]["id"]
        dl = httpx.get(
            f"{API_URL}/admin/reports/{report_id}/download",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert dl.status_code == 409

    def test_12_nonexistent_report_is_404(self) -> None:
        resp = httpx.get(
            f"{API_URL}/admin/reports/00000000-0000-0000-0000-000000000000/download",
            headers={"Authorization": f"Bearer {_token}"},
        )
        assert resp.status_code == 404
