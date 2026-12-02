# ABOUTME: Regression tests for cleanup_spec 3.2: TAK TLS trust uses the whole
# ABOUTME: CA chain from the P12 and falls back to the system trust store.
"""cleanup_spec.md 3.2 — trust anchors for TAK server connections.

Both connection paths trusted only ``additional_certificates[0]`` from
the client P12, so a TAK server whose certificate is issued by an
intermediate CA could not be verified. When the P12 carried no CA, the
pytak path trusted nothing at all (pytak builds a bare
``SSLContext(PROTOCOL_TLS_CLIENT)``), which pushed operators to switch
verification off.

These tests use a real root -> intermediate -> server certificate chain,
a real local TLS server that presents only its leaf certificate, and
real pytak. The P12 carries [intermediate, root].
"""

import asyncio
import datetime
import ssl
from unittest.mock import AsyncMock, patch

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from models.dto import TakServerDTO
from services.cot_service_integration import QueuedCOTService
from tests.unit.test_t_cleanup_phase2_key_files import (  # noqa: F401
    _make_service,
    _reset_singleton,
    cert_dir,
)

P12_PASSWORD = "trust-test-password"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(subject_cn, subject_key, issuer_cn, issuer_key, *, ca, san=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


# Built once per module: root -> intermediate -> server leaf
ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
ROOT = _issue("Trust Test Root", ROOT_KEY, "Trust Test Root", ROOT_KEY, ca=True)
INT_KEY = ec.generate_private_key(ec.SECP256R1())
INTERMEDIATE = _issue(
    "Trust Test Intermediate", INT_KEY, "Trust Test Root", ROOT_KEY, ca=True
)
LEAF_KEY = ec.generate_private_key(ec.SECP256R1())
LEAF = _issue(
    "localhost", LEAF_KEY, "Trust Test Intermediate", INT_KEY,
    ca=False, san="localhost",
)


def _client_p12(cas) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _issue("trust-test-client", key, "trust-test-client", key, ca=False)
    return pkcs12.serialize_key_and_certificates(
        name=b"client", key=key, cert=cert, cas=cas,
        encryption_algorithm=serialization.BestAvailableEncryption(
            P12_PASSWORD.encode()
        ),
    )


def _tak_server(port: int, cas) -> TakServerDTO:
    return TakServerDTO(
        id=1, name="trust-test", host="localhost", port=port,
        protocol="tls", verify_ssl=True,
        cert_p12=_client_p12(cas), cert_password=P12_PASSWORD,
        has_cert_password=True,
    )


@pytest.fixture
async def chained_tls_server(tmp_path):
    """TLS server presenting only its leaf, issued by the intermediate."""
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

    release = asyncio.Event()

    async def _hold(reader, writer):
        await release.wait()
        writer.close()

    server = await asyncio.start_server(_hold, "127.0.0.1", 0, ssl=ctx)
    yield server.sockets[0].getsockname()[1]
    release.set()
    server.close()
    await server.wait_closed()


async def _probe(service, dto) -> bool:
    with patch.object(
        QueuedCOTService, "_fetch_tak_server_dto",
        new=AsyncMock(return_value=dto),
    ):
        return await service._tak_health_check(1)


class TestFullChainFromP12:
    async def test_pytak_path_trusts_whole_chain(
        self, cert_dir, chained_tls_server
    ):
        service = _make_service()
        dto = _tak_server(chained_tls_server, cas=[INTERMEDIATE, ROOT])
        assert await _probe(service, dto) is True
        assert list(cert_dir.iterdir()) == []

    async def test_direct_path_trusts_whole_chain(
        self, cert_dir, chained_tls_server
    ):
        dto = _tak_server(chained_tls_server, cas=[INTERMEDIATE, ROOT])
        sent = await QueuedCOTService._send_cot_to_tak_server_direct(
            [b"<event/>"], dto
        )
        assert sent is True
        assert list(cert_dir.iterdir()) == []


class TestSystemTrustFallback:
    async def test_no_ca_in_p12_uses_system_bundle(self, cert_dir):
        service = _make_service()
        config = await service._create_pytak_config(_tak_server(1, cas=None))
        try:
            assert config.get("PYTAK_TLS_CLIENT_CAFILE") == certifi.where()
        finally:
            QueuedCOTService._cleanup_pytak_config_files(config)
        # Our temp cert/key are gone; the system bundle is untouched
        assert list(cert_dir.iterdir()) == []
        with open(certifi.where(), "rb") as bundle:
            assert b"BEGIN CERTIFICATE" in bundle.read(4096)

    async def test_verification_still_enforced_without_ca(
        self, cert_dir, chained_tls_server
    ):
        """No CA configured is not a licence to trust anything: our test
        root is not in the system bundle, so the probe must fail."""
        service = _make_service()
        dto = _tak_server(chained_tls_server, cas=None)
        assert await _probe(service, dto) is False
        assert list(cert_dir.iterdir()) == []
