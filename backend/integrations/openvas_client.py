"""OpenVAS / Greenbone GMP client.

Connects to a client's OpenVAS scanner via the Greenbone Management Protocol
(GMP) over TLS and pulls finished scan results filtered by severity threshold.

Credentials are read from Vault at runtime (openvas_username / openvas_password).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.integrations.vault_client import read_secret


class OpenVASClientError(RuntimeError):
    pass


_MISSING_CREDENTIALS_MESSAGE = "Connector credentials are missing or invalid"


def _gmp_available() -> bool:
    try:
        from gvm.connections import TLSConnection  # noqa: F401
        return True
    except ImportError:
        return False


def _open_gmp(*, host: str, port: int, username: str, password: str):
    """Return an authenticated Gmp context manager."""
    from gvm.connections import TLSConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeCheckCommandTransform

    connection = TLSConnection(hostname=host, port=port)
    transform = EtreeCheckCommandTransform()
    gmp = Gmp(connection=connection, transform=transform)
    gmp.__enter__()
    try:
        gmp.authenticate(username, password)
    except Exception:
        gmp.__exit__(None, None, None)
        raise
    return gmp


def get_openvas_version(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
) -> str:
    """Authenticate and return the GMP version string.

    This is the canonical connectivity test — it authenticates and calls
    get_version() without pulling any findings data.
    """
    if not _gmp_available():
        raise OpenVASClientError(
            "python-gvm is not installed. Add 'python-gvm' to requirements.txt."
        )
    from gvm.connections import TLSConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeCheckCommandTransform

    connection = TLSConnection(hostname=host, port=port)
    transform = EtreeCheckCommandTransform()
    with Gmp(connection=connection, transform=transform) as gmp:
        gmp.authenticate(username, password)
        try:
            resp = gmp.get_version()
            version = (resp.findtext("version") or "").strip()
            return version or "unknown"
        except Exception:
            return "unknown"


def pull_scan_results(
    *,
    host: str,
    port: int = 9390,
    username: str,
    password: str,
    min_severity: float = 0.0,
    since_datetime: datetime | None = None,
) -> list[dict[str, Any]]:
    """Connect to OpenVAS GMP and return scan findings.

    Parameters:
        min_severity: CVSS threshold — 0.0 collects all findings.
        since_datetime: when set, only results modified after this timestamp
                        are returned (incremental sync via GMP filter).

    Returns a list of dicts:
        {host, port, nvt_name, cvss_score, cves, description, solution}
    """
    if not _gmp_available():
        raise OpenVASClientError(
            "python-gvm is not installed. Add 'python-gvm' to requirements.txt."
        )

    from gvm.connections import TLSConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeCheckCommandTransform

    filter_parts = ["apply_overrides=0", "rows=-1"]
    if min_severity > 0:
        filter_parts.append(f"severity>={min_severity}")
    if since_datetime is not None:
        since_str = since_datetime.strftime("%Y-%m-%dT%H:%M:%S")
        filter_parts.append(f"modified>{since_str}")
    filter_string = " and ".join(filter_parts)

    results: list[dict[str, Any]] = []

    connection = TLSConnection(hostname=host, port=port)
    transform = EtreeCheckCommandTransform()

    with Gmp(connection=connection, transform=transform) as gmp:
        gmp.authenticate(username, password)

        response = gmp.get_results(filter_string=filter_string)

        for result in response.findall("result"):
            severity_text = (result.findtext("severity") or "0").strip()
            try:
                severity = float(severity_text)
            except ValueError:
                severity = 0.0
            if min_severity > 0 and severity < min_severity:
                continue

            host_elem = result.find("host")
            asset_host = (host_elem.text or "").strip() if host_elem is not None else ""
            asset_port = (result.findtext("port") or "").strip()

            nvt = result.find("nvt")
            nvt_name = (nvt.findtext("name") or "").strip() if nvt is not None else ""
            cve_refs = []
            if nvt is not None:
                for ref in nvt.findall("refs/ref"):
                    if ref.get("type", "").upper() == "CVE":
                        cve_refs.append(ref.get("id", ""))

            description = (result.findtext("description") or "").strip()
            solution = ""
            if nvt is not None:
                solution = (nvt.findtext("solution") or "").strip()

            results.append({
                "host": asset_host,
                "port": asset_port,
                "nvt_name": nvt_name,
                "cvss_score": severity,
                "cves": cve_refs,
                "description": description,
                "solution": solution,
            })

    return results


def pull_scan_results_for_client(client_vault_path: str, openvas_url: str) -> list[dict[str, Any]]:
    """High-level helper: read creds from Vault then pull results."""
    secret = read_secret(client_vault_path) or {}
    username = secret.get("openvas_username") or secret.get("username", "")
    password = secret.get("openvas_password") or secret.get("password", "")
    if not username or not password:
        raise OpenVASClientError(_MISSING_CREDENTIALS_MESSAGE)

    # openvas_url format: "host:port" or just "host"
    parts = openvas_url.rsplit(":", 1)
    host = parts[0].replace("https://", "").replace("http://", "")
    port = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 9390

    return pull_scan_results(host=host, port=port, username=username, password=password)
