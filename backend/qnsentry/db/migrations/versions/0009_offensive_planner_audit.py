"""The planner's choices in the audit log (#103).

The attack planner now chooses each next step of an offensive run; every choice, and why, is
written to offensive_audit_log with the new action step_planned. The plan itself needs no
schema change: it is JSONB and gains the keys justification and planner.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-14 20:00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = '0009'
down_revision: str | None = '0008'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_ACTIONS = (
    'lab_target_set', 'authorization_checked', 'run_started', 'run_refused', 'step_approved',
    'step_refused', 'step_executed', 'step_blocked', 'run_stopped', 'kill_switch', 'run_finished',
)
NEW_ACTIONS = (*OLD_ACTIONS, 'step_planned')


def action_check(actions: tuple[str, ...]) -> str:
    return 'action IN (' + ', '.join(f"'{action}'" for action in actions) + ')'


def upgrade() -> None:
    # step_planned (12) fits the column, which is as long as authorization_checked (21)
    op.drop_constraint('auditaction', 'offensive_audit_log', type_='check')
    op.create_check_constraint('auditaction', 'offensive_audit_log', action_check(NEW_ACTIONS))


def downgrade() -> None:
    # The log is append-only, so step_planned entries cannot be removed. NOT VALID keeps them
    # while new rows must again use the old actions.
    op.drop_constraint('auditaction', 'offensive_audit_log', type_='check')
    op.execute(
        f"ALTER TABLE offensive_audit_log ADD CONSTRAINT auditaction CHECK ({action_check(OLD_ACTIONS)}) NOT VALID"
    )
