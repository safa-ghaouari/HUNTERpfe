"""IoC deduplication: remove duplicate rows and add functional unique index.

Revision ID: 20260514_0025
Revises: 20260514_0024
"""

from alembic import op

revision = "20260514_0025"
down_revision = "20260514_0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Remove duplicate IoC rows, keeping the one with the highest confidence
    # per (type, lower(value_normalized)).  Ties broken by newest last_seen_at,
    # then oldest first_seen_at (keep the original observation).
    op.execute(
        """
        DELETE FROM iocs
        WHERE id NOT IN (
            SELECT DISTINCT ON (type, lower(value_normalized)) id
            FROM iocs
            ORDER BY type, lower(value_normalized),
                     confidence DESC, last_seen_at DESC, first_seen_at ASC
        )
        """
    )

    # Enforce uniqueness at the DB level so concurrent insertions can no longer
    # produce duplicate rows.  The functional index on lower(value_normalized)
    # matches the ON CONFLICT target used by _upsert_iocs.
    op.execute(
        """
        CREATE UNIQUE INDEX uq_iocs_type_value_normalized
        ON iocs (type, lower(value_normalized))
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_iocs_type_value_normalized")
