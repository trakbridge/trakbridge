# ABOUTME: Regression tests for cleanup_spec 2.1: TAK client cert/key/CA temp
# ABOUTME: files must be deleted after every connection attempt, success or not.
"""cleanup_spec.md 2.1 — private key files written to disk, never cleaned up.

`_create_pytak_config()` extracted the TAK server's P12 into three PEM
temp files (client cert, unencrypted private key, CA) on every call —
every connection and every 30-second health check — and nothing ever
deleted them. The direct-send path deleted cert and key but leaked the
CA file.

pytak reads the files once, while building its SSL context inside
`protocol_factory()`, so they can be deleted as soon as that returns or
raises.

These tests use a real P12, a real local TLS server and real pytak, with
server certificate verification on (the P12's CA is the test server's
self-signed certificate).
Every temp file is redirected into a per-test directory so "nothing left
behind" is simply "the directory is empty". Only the DB lookup of the
TAK server is stubbed.
"""

import asyncio
import datetime
import logging
import ssl
import tempfile
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from models.dto import TakServerDTO
from services.cot_service import reset_cot_service
from services.cot_service_integration import QueuedCOTService

P12_PASSWORD = "p12-test-password"


# ---------------------------------------------------------------------------
# Certificate helpers
# ---------------------------------------------------------------------------


def _self_signed(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


# One server identity per test run; the client P12 trusts it as its CA.
SERVER_KEY, SERVER_CERT = _self_signed("localhost")


def _client_p12() -> bytes:
    """A client cert + key, with the test server's cert as the CA."""
    key, cert = _self_signed("trakbridge-test-client")
    return pkcs12.serialize_key_and_certificates(
        name=b"client",
        key=key,
        cert=cert,
        cas=[SERVER_CERT],
        encryption_algorithm=serialization.BestAvailableEncryption(
            P12_PASSWORD.encode()
        ),
    )


def _tak_server(port: int, server_id: int = 1) -> TakServerDTO:
    return TakServerDTO(
        id=server_id,
        name="key-file-test",
        host="localhost",
        port=port,
        protocol="tls",
        verify_ssl=True,
        cert_p12=_client_p12(),
        cert_password=P12_PASSWORD,
        has_cert_password=True,
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_singleton():
    reset_cot_service()
    yield
    reset_cot_service()


@pytest.fixture
def cert_dir(tmp_path, monkeypatch):
    """Route every tempfile.mkstemp() call into an isolated directory."""
    target = tmp_path / "tempfiles"
    target.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(target))
    return target


@pytest.fixture
async def tls_server(tmp_path):
    """A real local TLS listener that accepts and holds connections."""
    key, cert = SERVER_KEY, SERVER_CERT
    cert_path = tmp_path / "server_cert.pem"
    key_path = tmp_path / "server_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_path), str(key_path))

    release = asyncio.Event()
    writers = []

    async def _hold(reader, writer):
        writers.append(writer)
        await release.wait()
        writer.close()

    server = await asyncio.start_server(
        _hold, "127.0.0.1", 0, ssl=server_ctx
    )
    port = server.sockets[0].getsockname()[1]
    yield port
    release.set()
    server.close()
    await server.wait_closed()


def _closed_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _make_service():
    with (
        patch("services.cot_service_integration.get_queue_manager"),
        patch("services.cot_service_integration.get_queue_monitoring_service"),
    ):
        return QueuedCOTService(_bypass_singleton_check=True)


async def _close(connection):
    reader_writer = (
        connection if isinstance(connection, tuple) else (None, connection)
    )
    writer = reader_writer[1]
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=2)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestPytakConfigFiles:
    async def test_config_writes_cert_key_and_ca(self, cert_dir):
        """Baseline: the P12 is really unpacked into three PEM files."""
        service = _make_service()
        config = await service._create_pytak_config(_tak_server(port=1))
        try:
            assert len(list(cert_dir.iterdir())) == 3
            assert config.get("PYTAK_TLS_CLIENT_CERT")
            assert config.get("PYTAK_TLS_CLIENT_KEY")
            assert config.get("PYTAK_TLS_CLIENT_CAFILE")
        finally:
            QueuedCOTService._cleanup_pytak_config_files(config)
        assert list(cert_dir.iterdir()) == []

    def test_cleanup_tolerates_config_without_files(self):
        QueuedCOTService._cleanup_pytak_config_files({})
        QueuedCOTService._cleanup_pytak_config_files(None)


class TestHealthCheckLeavesNoFiles:
    async def test_successful_probe(self, cert_dir, tls_server):
        service = _make_service()
        with patch.object(
            QueuedCOTService,
            "_fetch_tak_server_dto",
            new=AsyncMock(return_value=_tak_server(tls_server)),
        ):
            assert await service._tak_health_check(1) is True
        assert list(cert_dir.iterdir()) == []

    async def test_failed_probe(self, cert_dir):
        service = _make_service()
        with patch.object(
            QueuedCOTService,
            "_fetch_tak_server_dto",
            new=AsyncMock(return_value=_tak_server(_closed_port())),
        ):
            assert await service._tak_health_check(1) is False
        assert list(cert_dir.iterdir()) == []


class TestConnectionLeavesNoFiles:
    async def test_successful_connection_stays_usable(
        self, cert_dir, tls_server
    ):
        service = _make_service()
        with patch.object(
            service, "_get_tak_circuit_breaker", return_value=None
        ):
            connection = await service._create_pytak_connection(
                _tak_server(tls_server)
            )
        assert connection is not None
        try:
            assert list(cert_dir.iterdir()) == []
            # The SSL context already holds the key; the socket still works
            writer = connection[1] if isinstance(connection, tuple) else None
            if writer is not None:
                writer.write(b"<event/>")
                await writer.drain()
        finally:
            await _close(connection)

    async def test_failed_connection(self, cert_dir, caplog):
        service = _make_service()
        with (
            patch.object(
                service, "_get_tak_circuit_breaker", return_value=None
            ),
            caplog.at_level(logging.ERROR),
        ):
            connection = await service._create_pytak_connection(
                _tak_server(_closed_port())
            )
        assert connection is None
        assert "Failed to connect to TAK server key-file-test" in caplog.text
        assert list(cert_dir.iterdir()) == []


class TestDirectSendLeavesNoFiles:
    async def test_direct_send_removes_ca_file_too(
        self, cert_dir, tls_server
    ):
        sent = await QueuedCOTService._send_cot_to_tak_server_direct(
            [b"<event/>"], _tak_server(tls_server)
        )
        assert sent is True
        assert list(cert_dir.iterdir()) == []
