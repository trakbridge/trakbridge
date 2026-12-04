# ABOUTME: Unit tests for CA certificate upload handling in stream routes.
# ABOUTME: Covers PEM/DER validation, file size limits, and the remove-ca-cert endpoint.

import io
import ssl
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _generate_ca_pem():
    """Return PEM bytes for a self-signed CA certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _generate_ca_der():
    """Return DER bytes for a self-signed CA certificate."""
    from cryptography.hazmat.primitives import serialization
    pem = _generate_ca_pem()
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    cert = x509.load_pem_x509_certificate(pem, default_backend())
    return cert.public_bytes(serialization.Encoding.DER)


def _make_file_storage(data: bytes, filename: str = "ca.crt"):
    """Build a minimal FileStorage-like object."""
    fs = MagicMock()
    fs.filename = filename
    fs.read.return_value = data
    return fs


# ---------------------------------------------------------------------------
# Tests: read_ca_upload
# ---------------------------------------------------------------------------

class TestValidateAndReadCaCert:
    def test_accepts_valid_pem(self):
        from services.cert_utils import read_ca_upload

        pem = _generate_ca_pem()
        fs = _make_file_storage(pem, "ca.pem")
        cert_bytes, filename = read_ca_upload(fs)
        assert cert_bytes == pem
        assert filename == "ca.pem"

    def test_accepts_valid_der(self):
        from services.cert_utils import read_ca_upload

        der = _generate_ca_der()
        fs = _make_file_storage(der, "ca.der")
        cert_bytes, filename = read_ca_upload(fs)
        # DER uploads are stored as PEM so every consumer can load them
        assert cert_bytes == ssl.DER_cert_to_PEM_cert(der).encode()
        assert filename == "ca.der"

    def test_rejects_empty_file(self):
        from services.cert_utils import read_ca_upload

        fs = _make_file_storage(b"", "ca.crt")
        with pytest.raises(ValueError, match="empty"):
            read_ca_upload(fs)

    def test_rejects_oversized_file(self):
        from services.cert_utils import read_ca_upload

        fs = _make_file_storage(b"x" * (51 * 1024), "ca.crt")
        with pytest.raises(ValueError, match="too large"):
            read_ca_upload(fs)

    def test_rejects_non_certificate_data(self):
        from services.cert_utils import read_ca_upload

        fs = _make_file_storage(b"not a certificate at all", "ca.crt")
        with pytest.raises(ValueError, match="not a valid"):
            read_ca_upload(fs)

    def test_rejects_garbage_pem_header(self):
        from services.cert_utils import read_ca_upload

        # Looks like PEM but is corrupt
        fs = _make_file_storage(b"-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n", "ca.crt")
        with pytest.raises(ValueError, match="not a valid"):
            read_ca_upload(fs)

    def test_traversal_filename_is_sanitized(self):
        """A path-traversal filename like ../../etc/evil.pem must be sanitized."""
        from services.cert_utils import read_ca_upload

        pem = _generate_ca_pem()
        fs = _make_file_storage(pem, "../../etc/evil.pem")
        cert_bytes, filename = read_ca_upload(fs)
        assert cert_bytes == pem
        assert "/" not in filename
        assert "\\" not in filename
        assert ".." not in filename

    def test_all_invalid_filename_is_rejected(self):
        """A filename that reduces to empty after sanitization must raise ValueError."""
        from services.cert_utils import read_ca_upload

        pem = _generate_ca_pem()
        # '..' sanitizes to '' with secure_filename; '///' also reduces to ''
        fs = _make_file_storage(pem, "..")
        with pytest.raises(ValueError, match="filename"):
            read_ca_upload(fs)
