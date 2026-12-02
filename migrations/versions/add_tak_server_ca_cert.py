"""
ABOUTME: Migration adding an uploaded CA certificate (PEM) and its filename to
ABOUTME: tak_servers, so servers on a private CA can be verified.

Revision ID: add_tak_server_ca_cert
Revises: add_user_api_keys
Create Date: 2026-12-02
"""

import sqlalchemy as sa

from migrations.migration_utils import safe_add_column, safe_drop_column

revision = "add_tak_server_ca_cert"
down_revision = "add_user_api_keys"
branch_labels = None
depends_on = None


def upgrade():
    safe_add_column(
        "tak_servers",
        "ca_cert",
        sa.Column("ca_cert", sa.LargeBinary(), nullable=True),
    )
    safe_add_column(
        "tak_servers",
        "ca_cert_filename",
        sa.Column("ca_cert_filename", sa.String(length=255), nullable=True),
    )


def downgrade():
    safe_drop_column("tak_servers", "ca_cert_filename")
    safe_drop_column("tak_servers", "ca_cert")
