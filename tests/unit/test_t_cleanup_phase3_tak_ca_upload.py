# ABOUTME: Regression tests for cleanup_spec 3.2: a per-TAK-server CA upload
# ABOUTME: trusted by every connection path, and the shared CA validator.
"""cleanup_spec.md 3.2 — uploaded CA certificates for TAK servers.

Not every TAK client P12 carries the server's CA chain. Operators had
no way to supply it, so the only way to connect was to switch
verification off. A TAK server can now hold an uploaded CA certificate
(or chain), stored as PEM, which the pytak worker path, the direct-send
path and the connection tester all trust alongside the P12's own chain.

Stream CA uploads share the same validator. It used to store DER files
as raw DER, which ``build_ssl_context`` then tried to decode as ASCII
PEM; uploads are now always normalised to PEM, and rows already stored
as DER still load.

Connection tests use a real root -> intermediate -> leaf chain and a
real TLS server presenting only its leaf; the client P12 carries no CA.
"""

import base64
import io
import socket
import ssl
import threading
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import g

from models.dto import TakServerDTO
from models.tak_server import TakServer
from services.cert_utils import (
    build_ssl_context,
    ca_pem_from_bytes,
    validate_ca_upload,
)
from services.cot_service_integration import QueuedCOTService
from services.tak_servers_service import TakServerConnectionTester
from tests.conftest import get_csrf_token
from tests.unit.test_t_cleanup_phase2_key_files import (  # noqa: F401
    _make_service,
    _reset_singleton,
    cert_dir,
)
from tests.unit.test_t_cleanup_phase3_tak_trust import (  # noqa: F401
    INTERMEDIATE,
    LEAF,
    LEAF_KEY,
    P12_PASSWORD,
    ROOT,
    _client_p12,
    _probe,
    chained_tls_server,
)

ROOT_PEM = ROOT.public_bytes(serialization.Encoding.PEM)
ROOT_DER = ROOT.public_bytes(serialization.Encoding.DER)
CHAIN_PEM = INTERMEDIATE.public_bytes(serialization.Encoding.PEM) + ROOT_PEM


def _dto(port, *, ca_cert=None) -> TakServerDTO:
    return TakServerDTO(
        id=1, name="ca-upload-test", host="localhost", port=port,
        protocol="tls", verify_ssl=True,
        cert_p12=_client_p12(cas=None), cert_password=P12_PASSWORD,
        has_cert_password=True, ca_cert=ca_cert,
    )


# ===========================================================================
# Shared validator
# ===========================================================================


class TestCaValidator:
    def test_der_is_normalised_to_pem(self):
        pem, name = validate_ca_upload(ROOT_DER, "root.der")
        assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
        assert x509.load_pem_x509_certificate(pem) == ROOT
        assert name == "root.der"

    def test_pem_chain_keeps_every_certificate(self):
        pem, _ = validate_ca_upload(CHAIN_PEM, "chain.pem")
        assert x509.load_pem_x509_certificates(pem) == [INTERMEDIATE, ROOT]

    def test_private_key_is_rejected(self):
        key_pem = LEAF_KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with pytest.raises(ValueError, match="not a valid"):
            validate_ca_upload(key_pem, "key.pem")

    def test_oversized_and_empty_are_rejected(self):
        with pytest.raises(ValueError, match="too large"):
            validate_ca_upload(b"x" * (51 * 1024), "ca.pem")
        with pytest.raises(ValueError, match="empty"):
            validate_ca_upload(b"", "ca.pem")

    def test_unsafe_filename_is_sanitised(self):
        _, name = validate_ca_upload(ROOT_PEM, "../../etc/evil.pem")
        assert "/" not in name and ".." not in name


class TestStreamSslContext:
    def test_legacy_der_row_still_loads(self):
        """Rows stored as raw DER before uploads were normalised."""
        stream = SimpleNamespace(ca_cert=ROOT_DER, tak_server=None)
        ctx = build_ssl_context("upload", stream)
        assert ROOT_DER in ctx.get_ca_certs(binary_form=True)

    def test_tak_server_source_includes_uploaded_ca(self):
        tak = SimpleNamespace(cert_p12=None, ca_cert=ROOT_PEM)
        stream = SimpleNamespace(ca_cert=None, tak_server=tak)
        ctx = build_ssl_context("tak_server", stream)
        assert ROOT_DER in ctx.get_ca_certs(binary_form=True)

    def test_ca_pem_from_bytes_passes_pem_chain_through(self):
        assert x509.load_pem_x509_certificates(
            ca_pem_from_bytes(CHAIN_PEM)
        ) == [INTERMEDIATE, ROOT]


# ===========================================================================
# Connection paths trust the uploaded CA
# ===========================================================================


class TestConnectionPathsTrustUploadedCa:
    async def test_pytak_path(self, cert_dir, chained_tls_server):
        service = _make_service()
        dto = _dto(chained_tls_server, ca_cert=CHAIN_PEM)
        assert await _probe(service, dto) is True
        assert list(cert_dir.iterdir()) == []

    async def test_direct_path(self, cert_dir, chained_tls_server):
        dto = _dto(chained_tls_server, ca_cert=CHAIN_PEM)
        sent = await QueuedCOTService._send_cot_to_tak_server_direct(
            [b"<event/>"], dto
        )
        assert sent is True
        assert list(cert_dir.iterdir()) == []

    async def test_connection_tester(self, chained_tls_server):
        dto = _dto(chained_tls_server, ca_cert=CHAIN_PEM)
        result = await TakServerConnectionTester.test_pytak_connection(dto)
        assert result["success"] is True, result
        assert not result.get("warnings")

    async def test_connection_tester_without_ca_still_verifies(
        self, chained_tls_server
    ):
        """No CA anywhere: verify against the system store, which does
        not know our test root, and never advise disabling verification."""
        dto = _dto(chained_tls_server)
        result = await TakServerConnectionTester.test_pytak_connection(dto)
        assert result["success"] is False
        warnings = " ".join(result.get("warnings", []))
        assert "system trust store" in warnings
        assert "disabling SSL verification" not in warnings


# ===========================================================================
# Routes
# ===========================================================================


@pytest.fixture
def threaded_tls_server(tmp_path):
    """TLS server on its own thread, for routes that call asyncio.run()."""
    cert_path = tmp_path / "leaf.pem"
    key_path = tmp_path / "leaf.key"
    cert_path.write_bytes(LEAF.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        LEAF_KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))

    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()
    conns = []

    def _serve():
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except (socket.timeout, OSError):
                continue
            raw.settimeout(5)
            try:
                conns.append(ctx.wrap_socket(raw, server_side=True))
            except (ssl.SSLError, OSError):
                raw.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1]
    stop.set()
    thread.join(timeout=2)
    for conn in conns:
        conn.close()
    listener.close()


@pytest.fixture
def admin(authenticated_client, app, db_session):
    g.pop("current_user", None)
    return authenticated_client("admin")


def _form(app, client, **extra):
    data = {
        "name": "CA Upload Server",
        "host": "tak.example.com",
        "port": "8089",
        "protocol": "tls",
        "verify_ssl": "true",
        "csrf_token": get_csrf_token(client, app),
    }
    data.update(extra)
    return data


def _server(db_session, name="CA Upload Server") -> TakServer:
    db_session.expire_all()
    return TakServer.query.filter_by(name=name).one_or_none()


class TestTakServerRoutes:
    def test_create_with_der_ca_stores_pem(self, app, admin, db_session):
        resp = admin.post(
            "/tak-servers/create",
            data=_form(
                app, admin, ca_cert_file=(io.BytesIO(ROOT_DER), "../root.der")
            ),
            content_type="multipart/form-data",
        )
        assert resp.status_code == 302
        server = _server(db_session)
        assert server is not None
        assert x509.load_pem_x509_certificate(server.ca_cert) == ROOT
        assert server.ca_cert_filename == "root.der"

    def test_create_with_invalid_ca_is_refused(self, app, admin, db_session):
        resp = admin.post(
            "/tak-servers/create",
            data=_form(
                app, admin, ca_cert_file=(io.BytesIO(b"nonsense"), "ca.pem")
            ),
            content_type="multipart/form-data",
        )
        assert resp.status_code == 302
        assert _server(db_session) is None

    def test_edit_replaces_then_removes_ca(self, app, admin, db_session):
        server = TakServer(
            name="CA Upload Server", host="tak.example.com", port=8089,
            protocol="tls", ca_cert=ROOT_PEM, ca_cert_filename="old.pem",
        )
        db_session.add(server)
        db_session.commit()
        server_id = server.id

        g.pop("current_user", None)
        resp = admin.post(
            f"/tak-servers/{server_id}/edit",
            data=_form(
                app, admin, ca_cert_file=(io.BytesIO(CHAIN_PEM), "chain.pem")
            ),
            content_type="multipart/form-data",
        )
        assert resp.status_code == 302
        server = _server(db_session)
        assert x509.load_pem_x509_certificates(server.ca_cert) == [
            INTERMEDIATE, ROOT,
        ]
        assert server.ca_cert_filename == "chain.pem"

        # An edit that touches nothing CA-related keeps the CA
        g.pop("current_user", None)
        admin.post(
            f"/tak-servers/{server_id}/edit",
            data=_form(app, admin),
            content_type="multipart/form-data",
        )
        assert _server(db_session).ca_cert_filename == "chain.pem"

        g.pop("current_user", None)
        admin.post(
            f"/tak-servers/{server_id}/edit",
            data=_form(app, admin, remove_ca_cert="on"),
            content_type="multipart/form-data",
        )
        server = _server(db_session)
        assert server.ca_cert is None
        assert server.ca_cert_filename is None

    def test_json_create_accepts_base64_ca(self, app, admin, db_session):
        resp = admin.post(
            "/tak-servers/create",
            json={
                "name": "CA Upload Server", "host": "tak.example.com",
                "port": 8089, "protocol": "tls",
                "ca_cert_base64": base64.b64encode(ROOT_DER).decode(),
                "ca_cert_filename": "root.der",
            },
            headers={"X-CSRFToken": get_csrf_token(admin, app)},
        )
        assert resp.status_code == 200, resp.get_data(as_text=True)
        assert x509.load_pem_x509_certificate(
            _server(db_session).ca_cert
        ) == ROOT

    def test_detail_and_edit_pages_show_ca_filename(
        self, app, admin, db_session
    ):
        server = TakServer(
            name="CA Upload Server", host="tak.example.com", port=8089,
            protocol="tls", ca_cert=ROOT_PEM, ca_cert_filename="corp-root.pem",
        )
        db_session.add(server)
        db_session.commit()

        g.pop("current_user", None)
        detail = admin.get(f"/tak-servers/{server.id}")
        assert "corp-root.pem" in detail.get_data(as_text=True)
        g.pop("current_user", None)
        edit = admin.get(f"/tak-servers/{server.id}/edit")
        page = edit.get_data(as_text=True)
        assert "corp-root.pem" in page
        assert 'name="ca_cert_file"' in page
        assert 'name="remove_ca_cert"' in page

    def test_create_page_has_ca_upload(self, app, admin):
        page = admin.get("/tak-servers/create").get_data(as_text=True)
        assert 'name="ca_cert_file"' in page

    def test_test_config_trusts_supplied_ca(
        self, app, admin, threaded_tls_server
    ):
        payload = {
            "name": "probe", "host": "localhost",
            "port": threaded_tls_server, "protocol": "tls",
            "verify_ssl": True,
            "cert_p12": base64.b64encode(_client_p12(cas=None)).decode(),
            "cert_password": P12_PASSWORD,
        }
        headers = {"X-CSRFToken": get_csrf_token(admin, app)}

        without = admin.post(
            "/tak-servers/test-config", json=payload, headers=headers
        ).get_json()
        assert without["success"] is False

        g.pop("current_user", None)
        payload["ca_cert"] = base64.b64encode(CHAIN_PEM).decode()
        with_ca = admin.post(
            "/tak-servers/test-config", json=payload, headers=headers
        ).get_json()
        assert with_ca["success"] is True, with_ca
