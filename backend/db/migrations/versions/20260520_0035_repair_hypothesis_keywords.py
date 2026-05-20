"""Repair custom hunt hypotheses that had no search keywords.

Revision ID: 20260520_0035
Revises: 20260518_0034
Create Date: 2026-05-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20260520_0035"
down_revision = "20260518_0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        sa.text(
            """
            UPDATE hunt_hypotheses
            SET
                attack_name = 'Data Obfuscation: Junk Data',
                description = 'Detect data obfuscation using junk traffic or padded payloads to hide command-and-control or exfiltration activity.',
                mitre_technique_id = 'T1001.001',
                mitre_tactic = 'Command and Control',
                attack_category = 'c2',
                observable_types = ARRAY['network_connections', 'dns_queries', 'http_traffic']::varchar[],
                search_keywords = ARRAY[
                    'junk data',
                    'data obfuscation',
                    'padded payload',
                    'padding',
                    'randomized payload',
                    'encoded traffic',
                    'base64',
                    'protocol impersonation',
                    'long dns',
                    'unusual packet size'
                ]::varchar[],
                severity_hint = 'high'
            WHERE attack_name = 'junk data'
              AND COALESCE(array_length(search_keywords, 1), 0) = 0
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE hunt_hypotheses
            SET
                description = 'Detect attempts to intercept or bypass multi-factor authentication, including prompt fatigue, adversary-in-the-middle phishing, OTP capture, and suspicious MFA approval activity.',
                mitre_technique_id = 'T1111',
                mitre_tactic = 'Credential Access',
                attack_category = 'credential_access',
                observable_types = ARRAY['authentication_logs', 'email_headers', 'http_traffic']::varchar[],
                search_keywords = ARRAY[
                    'mfa',
                    'multi-factor',
                    '2fa',
                    'otp',
                    'one-time password',
                    'push fatigue',
                    'prompt bombing',
                    'mfa approved',
                    'mfa denied',
                    'impossible travel',
                    'session cookie',
                    'phishing proxy',
                    'adversary-in-the-middle',
                    'aitm'
                ]::varchar[],
                severity_hint = 'high'
            WHERE attack_name = 'Multi-Factor Authentication Interception'
              AND COALESCE(array_length(search_keywords, 1), 0) = 0
            """
        )
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            """
            UPDATE hunt_hypotheses
            SET
                attack_name = 'junk data',
                description = 'search for suspects data in the file system',
                observable_types = ARRAY['file_system']::varchar[],
                search_keywords = ARRAY[]::varchar[]
            WHERE attack_name = 'Data Obfuscation: Junk Data'
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE hunt_hypotheses
            SET
                description = 'search for the last logs in the platform',
                observable_types = ARRAY['authentication_logs']::varchar[],
                search_keywords = ARRAY[]::varchar[]
            WHERE attack_name = 'Multi-Factor Authentication Interception'
            """
        )
    )
