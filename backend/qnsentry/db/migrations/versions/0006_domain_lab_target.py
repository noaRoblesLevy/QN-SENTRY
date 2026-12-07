"""Add the lab_target flag to a domain (#100).

A domain may only be actively attacked (the offensive phase) when it is marked by hand as a
lab target we own. Existing domains get false, so no production client becomes a target by
the upgrade alone.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-07 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0006'
down_revision: str | None = '0005'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        'domains',
        sa.Column('lab_target', sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column('domains', 'lab_target')
