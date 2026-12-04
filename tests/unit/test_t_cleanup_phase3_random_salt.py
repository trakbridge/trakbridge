# ABOUTME: Regression tests for cleanup_spec 3.3: encrypted values use a random
# ABOUTME: PBKDF2 salt embedded in the ciphertext; legacy v1 values migrate.
"""cleanup_spec.md 3.3 — deterministic PBKDF2 salt.

The Fernet key was derived from the master key with a salt computed
from a fixed string (``sha256(f"{TB_ID}_salt_2024")``), so every
install with the default ``TB_ID`` shared one salt.

New values are written as ``ENC:v2:<salt>:<token>``: each service
instance picks a random 16-byte salt and stores it in the ciphertext,
so there is nothing new to persist and nothing new to lose. Derived
keys are cached per salt. ``ENC:v1`` and bare ``ENC:`` values still
decrypt with the legacy salt, and a startup migration re-encrypts them,
committing only if every value decrypts.
"""

import base64
import hashlib
import json
import logging
import os

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import services.encryption_service as es
from services.encryption_service import EncryptionService
from services.exceptions import EncryptionError

MASTER_KEY = "salt-test-master-key"


def _legacy_token(plaintext: str, master_key: str = MASTER_KEY) -> str:
    """Encrypt the way the fixed-salt code did, independently of it."""
    tb_id = os.environ.get("TB_ID", "tb_default")
    salt = hashlib.sha256(f"{tb_id}_salt_2024".encode()).digest()[:16]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_key.encode()))
    return base64.urlsafe_b64encode(
        Fernet(key).encrypt(plaintext.encode())
    ).decode()


def legacy_v1(plaintext: str, master_key: str = MASTER_KEY) -> str:
    return f"ENC:v1:{_legacy_token(plaintext, master_key)}"


def _salt_of(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.split(":")[2])


class TestV2Format:
    def test_new_values_are_v2_and_round_trip(self):
        service = EncryptionService(MASTER_KEY)
        value = service.encrypt_value("hunter2")
        assert value.startswith("ENC:v2:")
        assert len(value.split(":")) == 4
        assert len(_salt_of(value)) == 16
        assert service.decrypt_value(value) == "hunter2"

    def test_salt_is_random_not_legacy(self):
        tb_id = os.environ.get("TB_ID", "tb_default")
        legacy = hashlib.sha256(f"{tb_id}_salt_2024".encode()).digest()[:16]
        a = EncryptionService(MASTER_KEY).encrypt_value("x")
        b = EncryptionService(MASTER_KEY).encrypt_value("x")
        assert a.startswith("ENC:v2:") and b.startswith("ENC:v2:")
        assert _salt_of(a) != _salt_of(b)
        assert legacy not in (_salt_of(a), _salt_of(b))

    def test_any_instance_decrypts_any_salt(self):
        first = EncryptionService(MASTER_KEY).encrypt_value("from-run-1")
        second = EncryptionService(MASTER_KEY)
        assert second.decrypt_value(first) == "from-run-1"

    def test_key_derivation_cached_per_salt(self, monkeypatch):
        calls = {"n": 0}
        real = PBKDF2HMAC.derive

        def counting_derive(self, key_material):
            calls["n"] += 1
            return real(self, key_material)

        monkeypatch.setattr(es.PBKDF2HMAC, "derive", counting_derive)
        service = EncryptionService(MASTER_KEY)
        values = [service.encrypt_value(f"v{i}") for i in range(5)]
        for v in values:
            service.decrypt_value(v)
        assert calls["n"] == 1

    def test_wrong_master_key_fails(self):
        value = EncryptionService(MASTER_KEY).encrypt_value("secret")
        with pytest.raises(EncryptionError):
            EncryptionService("a-different-key").decrypt_value(value)

    def test_malformed_salt_fails(self):
        service = EncryptionService(MASTER_KEY)
        good = service.encrypt_value("secret").split(":")
        bad = f"ENC:v2:{base64.urlsafe_b64encode(b'short').decode()}:{good[3]}"
        with pytest.raises(EncryptionError):
            service.decrypt_value(bad)


class TestLegacyValues:
    def test_v1_still_decrypts(self):
        service = EncryptionService(MASTER_KEY)
        assert service.decrypt_value(legacy_v1("old-secret")) == "old-secret"

    def test_bare_enc_prefix_still_decrypts(self):
        service = EncryptionService(MASTER_KEY)
        bare = f"ENC:{_legacy_token('older-secret')}"
        assert service.decrypt_value(bare) == "older-secret"

    @pytest.mark.parametrize(
        "value, expected",
        [
            ("plain", False),
            ("", False),
            (None, False),
            ("ENC:v1:abc", True),
            ("ENC:abc", True),
            ("ENC:v2:abc:def", False),
        ],
    )
    def test_needs_reencryption(self, value, expected):
        assert EncryptionService.needs_reencryption(value) is expected


# ===========================================================================
# Startup migration
# ===========================================================================


@pytest.fixture
def service(app, monkeypatch):
    """The app's encryption service, with a known master key."""
    svc = EncryptionService(MASTER_KEY)
    monkeypatch.setattr(app, "encryption_service", svc, raising=False)
    monkeypatch.setattr(es, "encryption_service", svc)
    return svc


@pytest.fixture
def legacy_rows(db_session, service):
    from models.stream import Stream
    from models.tak_server import TakServer

    server = TakServer(
        name="Salt TAK", host="tak.example.com", port=8089,
        cert_password=legacy_v1("p12-pass"),
    )
    v2_value = service.encrypt_value("already-v2")
    stream = Stream(
        name="Salt stream", plugin_type="garmin",
        plugin_config=json.dumps({
            "username": "plain-user",
            "password": legacy_v1("plugin-pass"),
            "nested": {"token": legacy_v1("nested-token"), "n": 3},
            "list": [legacy_v1("in-list"), "plain"],
            "current": v2_value,
        }),
    )
    db_session.add_all([server, stream])
    db_session.commit()
    return server, stream, v2_value


class TestStartupMigration:
    def test_migrates_every_legacy_value(
        self, db_session, service, legacy_rows, caplog
    ):
        server, stream, v2_value = legacy_rows
        with caplog.at_level(logging.INFO):
            result = service.migrate_legacy_values()
        assert result == {"success": True, "migrated": 4}

        db_session.expire_all()
        assert server.cert_password.startswith("ENC:v2:")
        assert service.decrypt_value(server.cert_password) == "p12-pass"

        config = json.loads(stream.plugin_config)
        assert config["username"] == "plain-user"
        assert config["nested"]["n"] == 3
        assert config["list"][1] == "plain"
        assert config["current"] == v2_value
        for value, plain in [
            (config["password"], "plugin-pass"),
            (config["nested"]["token"], "nested-token"),
            (config["list"][0], "in-list"),
        ]:
            assert value.startswith("ENC:v2:")
            assert service.decrypt_value(value) == plain
        assert "Re-encrypted 4 legacy value(s)" in caplog.text

    def test_second_run_is_a_no_op(self, db_session, service, legacy_rows):
        service.migrate_legacy_values()
        assert service.migrate_legacy_values() == {
            "success": True, "migrated": 0,
        }

    def test_undecryptable_value_commits_nothing(
        self, db_session, service, legacy_rows, caplog
    ):
        from models.tak_server import TakServer

        server, stream, _ = legacy_rows
        db_session.add(TakServer(
            name="Other key TAK", host="tak2.example.com", port=8089,
            cert_password=legacy_v1("x", master_key="some-other-key"),
        ))
        db_session.commit()

        with caplog.at_level(logging.ERROR):
            result = service.migrate_legacy_values()
        assert result["success"] is False
        assert result["migrated"] == 0
        assert "Legacy encryption migration failed" in caplog.text

        db_session.expire_all()
        assert server.cert_password.startswith("ENC:v1:")
        assert json.loads(stream.plugin_config)["password"].startswith(
            "ENC:v1:"
        )
        # Legacy values remain readable
        assert service.decrypt_value(server.cert_password) == "p12-pass"


class TestStartupHook:
    def test_delayed_startup_runs_migration(
        self, app, db_session, service, legacy_rows, monkeypatch
    ):
        import app as app_module

        monkeypatch.setattr(app_module, "app", app)
        app_module.migrate_legacy_encryption_if_needed()
        db_session.expire_all()
        assert legacy_rows[0].cert_password.startswith("ENC:v2:")
