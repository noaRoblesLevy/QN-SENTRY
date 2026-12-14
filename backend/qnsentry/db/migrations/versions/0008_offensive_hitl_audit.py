"""Human approval of every offensive step and the append-only audit log (#107).

An offensive run now waits for a human before each step (status awaiting_approval) and keeps
the plan that was shown to the operator. Every offensive action is written to
offensive_audit_log, which the database itself keeps append-only.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-14 16:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0008'
down_revision: str | None = '0007'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_STATUSES = ('queued', 'running', 'completed', 'stopped', 'failed')
NEW_STATUSES = ('awaiting_approval', *OLD_STATUSES)

AUDIT_ACTIONS = (
    'lab_target_set', 'authorization_checked', 'run_started', 'run_refused', 'step_approved',
    'step_refused', 'step_executed', 'step_blocked', 'run_stopped', 'kill_switch', 'run_finished',
)

APPEND_ONLY = """
CREATE FUNCTION offensive_audit_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'offensive_audit_log is append-only: % is not allowed', TG_OP;
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER offensive_audit_log_no_change
    BEFORE UPDATE OR DELETE ON offensive_audit_log
    FOR EACH ROW EXECUTE FUNCTION offensive_audit_log_append_only();

CREATE TRIGGER offensive_audit_log_no_truncate
    BEFORE TRUNCATE ON offensive_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION offensive_audit_log_append_only();
"""


def status_check(statuses: tuple[str, ...]) -> str:
    return 'status IN (' + ', '.join(f"'{status}'" for status in statuses) + ')'


def upgrade() -> None:
    op.drop_constraint('offensiverunstatus', 'offensive_runs', type_='check')
    # A non-native enum is a VARCHAR as long as its longest value: 9, and awaiting_approval is 17
    op.alter_column('offensive_runs', 'status', type_=sa.String(length=17), existing_nullable=False)
    op.create_check_constraint('offensiverunstatus', 'offensive_runs', status_check(NEW_STATUSES))

    # Runs from before this migration were started without a name; they get "unknown"
    op.add_column(
        'offensive_runs',
        sa.Column('started_by', sa.String(length=100), nullable=False, server_default='unknown'),
    )
    op.alter_column('offensive_runs', 'started_by', server_default=None)
    op.add_column('offensive_runs', sa.Column('approved_by', sa.String(length=100), nullable=True))
    op.add_column(
        'offensive_runs',
        sa.Column(
            'plan', postgresql.JSONB(astext_type=sa.Text()), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.alter_column('offensive_runs', 'plan', server_default=None)
    op.add_column(
        'offensive_runs',
        sa.Column('next_step', sa.Integer(), server_default=sa.text('0'), nullable=False),
    )

    op.create_table(
        'offensive_audit_log',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column(
            'action',
            sa.Enum(*AUDIT_ACTIONS, name='auditaction', native_enum=False, create_constraint=True),
            nullable=False,
        ),
        sa.Column('operator', sa.String(length=100), nullable=False),
        sa.Column('domain_id', sa.Integer(), nullable=True),
        sa.Column('domain_name', sa.String(length=253), nullable=True),
        sa.Column('run_id', sa.Integer(), nullable=True),
        sa.Column('target', sa.Text(), nullable=True),
        sa.Column('technique', sa.String(length=20), nullable=True),
        sa.Column('result', sa.String(length=20), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.execute(APPEND_ONLY)


def downgrade() -> None:
    op.execute('DROP TABLE offensive_audit_log')  # drops its triggers with it
    op.execute('DROP FUNCTION offensive_audit_log_append_only()')
    op.drop_column('offensive_runs', 'next_step')
    op.drop_column('offensive_runs', 'plan')
    op.drop_column('offensive_runs', 'approved_by')
    op.drop_column('offensive_runs', 'started_by')
    # Runs that waited for approval cannot exist under the old rules: they end as stopped
    op.execute(
        "UPDATE offensive_runs SET status = 'stopped', finished_at = now(), "
        "stopped_reason = 'Stopped by a database downgrade.' WHERE status = 'awaiting_approval'"
    )
    op.drop_constraint('offensiverunstatus', 'offensive_runs', type_='check')
    op.alter_column('offensive_runs', 'status', type_=sa.String(length=9), existing_nullable=False)
    op.create_check_constraint('offensiverunstatus', 'offensive_runs', status_check(OLD_STATUSES))
