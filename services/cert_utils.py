# ABOUTME: Shared TLS certificate utilities for TAK servers and output plugins.
# ABOUTME: CA upload validation, CA extraction from P12 blobs, SSL contexts.

import ssl
from typing import Optional, Tuple

MAX_CA_UPLOAD_BYTES = 50 * 1024


def ca_pem_from_bytes(data: bytes) -> bytes:
    """Return CA certificate data as PEM.

    Accepts PEM (one certificate or a chain) or a single DER certificate.
    Raises ValueError if the data holds no X.509 certificate.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    try:
        certs = x509.load_pem_x509_certificates(data)
    except Exception:
        try:
            certs = [x509.load_der_x509_certificate(data)]
        except Exception:
            raise ValueError(
                "Uploaded file is not a valid PEM or DER X.509 certificate"
            )
    return b"".join(cert.public_bytes(Encoding.PEM) for cert in certs)


def validate_ca_upload(data: bytes, filename: str) -> Tuple[bytes, str]:
    """Validate an uploaded CA certificate (or chain).

    Returns (pem_bytes, safe_filename). The certificate is always returned
    as PEM so every consumer can load it the same way. Raises ValueError
    with a user-friendly message on any problem.
    """
    from werkzeug.utils import secure_filename

    if not data:
        raise ValueError("Uploaded CA certificate file is empty")
    if len(data) > MAX_CA_UPLOAD_BYTES:
        raise ValueError("CA certificate file is too large (max 50 KB)")

    # Sanitize the filename to prevent path-traversal attacks
    safe_filename = secure_filename(filename or "")
    if not safe_filename:
        raise ValueError("CA certificate filename is invalid or unsafe")

    return ca_pem_from_bytes(data), safe_filename


def read_ca_upload(file_storage) -> Tuple[bytes, str]:
    """Read and validate a CA certificate from a werkzeug FileStorage."""
    return validate_ca_upload(file_storage.read(), file_storage.filename)


def extract_ca_from_p12(p12_bytes: bytes, password: Optional[str]) -> bytes:
    """Extract the CA certificate chain from a PKCS#12 blob as PEM bytes.

    Returns the concatenated PEM bytes of all additional certificates (CA chain)
    found in the P12. Returns empty bytes if no CA chain is present.
    """
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.hazmat.primitives.serialization import Encoding

    password_bytes = password.encode() if password else None
    _, _, additional_certs = pkcs12.load_key_and_certificates(
        p12_bytes, password_bytes
    )
    if not additional_certs:
        return b""
    return b"".join(cert.public_bytes(Encoding.PEM) for cert in additional_certs)


def build_ssl_context(
    ca_source: str,
    stream,
) -> ssl.SSLContext:
    """Build an SSLContext for verifying a remote TLS endpoint.

    ca_source values:
      'system'     — Use Python's default system CA bundle (no extra config).
      'tak_server' — Trust the TAK server's uploaded CA and its P12 CA chain.
      'upload'     — Load the CA cert uploaded to stream.ca_cert.

    stream must have a .tak_server relationship with cert_p12, ca_cert and
    get_cert_password(), and a .ca_cert attribute holding the uploaded CA
    (or None). Uploaded CAs are stored as PEM; older rows may hold DER.
    """
    ctx = ssl.create_default_context()

    if ca_source == "tak_server":
        tak_server = stream.tak_server
        if tak_server and getattr(tak_server, "ca_cert", None):
            ctx.load_verify_locations(
                cadata=ca_pem_from_bytes(tak_server.ca_cert).decode("ascii")
            )
        if tak_server and tak_server.cert_p12:
            ca_pem = extract_ca_from_p12(
                tak_server.cert_p12, tak_server.get_cert_password()
            )
            if ca_pem:
                ctx.load_verify_locations(cadata=ca_pem.decode("ascii"))
    elif ca_source == "upload" and stream.ca_cert:
        ctx.load_verify_locations(
            cadata=ca_pem_from_bytes(stream.ca_cert).decode("ascii")
        )
    # 'system' — ctx already uses the system bundle, nothing to do

    return ctx
