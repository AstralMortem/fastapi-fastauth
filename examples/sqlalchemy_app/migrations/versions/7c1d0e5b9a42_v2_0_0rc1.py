"""user flags and refresh token rotation

Revision ID: 7c1d0e5b9a42
Revises: 24d4c52e52f3
Create Date: 2026-12-29 12:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "7c1d0e5b9a42"
down_revision: Union[str, Sequence[str], None] = "24d4c52e52f3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users",
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column(
        "users",
        sa.Column(
            "is_verified", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.add_column("auth_sessions", sa.Column("refresh_jti", sa.Uuid(), nullable=True))
    op.drop_index("idx_identity", table_name="auth_identities")
    # The table had two foreign keys on user_id. SQLite cannot drop a constraint,
    # so the table is copied without the extra one
    table = sa.Table(
        "auth_user_extra_permission_rel",
        sa.MetaData(),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "permission_id",
            sa.String(),
            sa.ForeignKey("auth_permissions.code", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "permission_id", "user_id", name="pk_user_extra_perm_rel"
        ),
    )
    with op.batch_alter_table(table.name, copy_from=table, recreate="always"):
        pass


def downgrade() -> None:
    """Downgrade schema."""
    op.create_index("idx_identity", "auth_identities", ["provider", "provider_user_id"])
    op.drop_column("auth_sessions", "refresh_jti")
    op.drop_column("users", "is_verified")
    op.drop_column("users", "is_active")
