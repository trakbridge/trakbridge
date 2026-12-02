# ABOUTME: Tests that the TAK server detail and edit pages render the stored
# ABOUTME: P12 certificate state, and never render the certificate password.
"""TAK server pages referenced fields that do not exist on the model
(``cert_p12_data``, ``p12_filename``, ``p12_password``, ``p12_cert``), so
the edit page never showed the current-certificate notice, the detail
page always showed ``client.p12`` and an unlocked password, and the
sample PyTAK config never listed the P12 lines.
"""

import pytest
from flask import g

from models.tak_server import TakServer

P12_PASSWORD = "s3cret-p12-passw0rd"


@pytest.fixture
def admin(authenticated_client, app, db_session):
    g.pop("current_user", None)
    return authenticated_client("admin")


@pytest.fixture
def server_with_p12(db_session):
    server = TakServer(
        name="Template Server", host="tak.example.com", port=8089,
        protocol="tls", cert_p12=b"p12-bytes",
        cert_p12_filename="ops-team.p12",
    )
    server.set_cert_password(P12_PASSWORD)
    db_session.add(server)
    db_session.commit()
    return server


def _page(client, url):
    g.pop("current_user", None)
    resp = client.get(url)
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


class TestDetailPage:
    def test_shows_stored_p12_filename(self, admin, server_with_p12):
        page = _page(admin, f"/tak-servers/{server_with_p12.id}")
        assert 'value="ops-team.p12"' in page
        assert 'value="client.p12"' not in page

    def test_password_indicator_shows_locked(self, admin, server_with_p12):
        page = _page(admin, f"/tak-servers/{server_with_p12.id}")
        assert "fa-lock" in page
        assert "fa-unlock" not in page

    def test_sample_config_lists_p12_without_secrets(
        self, admin, server_with_p12
    ):
        page = _page(admin, f"/tak-servers/{server_with_p12.id}")
        assert "PYTAK_TLS_CLIENT_P12=[path-to-cert.p12]" in page
        assert "PYTAK_TLS_CLIENT_P12_PASSWORD=[p12-password]" in page
        # Neither the plaintext nor the stored (encrypted) value appears
        assert P12_PASSWORD not in page
        assert server_with_p12.cert_password not in page

    def test_no_p12_shows_no_p12_lines(self, admin, db_session):
        server = TakServer(
            name="Plain Server", host="tak.example.com", port=8087,
            protocol="tls",
        )
        db_session.add(server)
        db_session.commit()
        page = _page(admin, f"/tak-servers/{server.id}")
        assert "PYTAK_TLS_CLIENT_P12" not in page


class TestEditPage:
    def test_shows_current_certificate_notice(self, admin, server_with_p12):
        page = _page(admin, f"/tak-servers/{server_with_p12.id}/edit")
        assert "Current Certificate" in page
        assert "ops-team.p12" in page
