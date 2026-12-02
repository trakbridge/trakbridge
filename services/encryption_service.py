"""
File: services/encryption_service.py

Description:
    Enhanced encryption service providing comprehensive cryptographic operations for
    sensitive data protection in the TrakBridge application. This service handles
    encryption/decryption of configuration data, certificate passwords, and plugin
    credentials using industry-standard cryptographic practices.

Key features:
    - Master key management with multiple source support (environment, file, generated)
    - Fernet-based symmetric encryption with PBKDF2 key derivation (100k+ iterations)
    - Versioned encryption format for future compatibility and migration support
    - Configuration-based encryption with selective field processing
    - Database key rotation capabilities for certificate and plugin password migration
    - Password hashing with enhanced security using PBKDF2-HMAC-SHA256
    - Health check and diagnostic capabilities for encryption system monitoring
    - Mixin class for plugin configuration encryption support


Author: Emfour Solutions
Created: 18-Jul-2025
"""

import base64
import binascii
import hashlib
import json
import logging

# Standard library imports
import os
import secrets
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidKey

# Third-party imports
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Local application imports
from services.exceptions import EncryptionDataError, EncryptionError
from services.logging_service import get_module_logger
from utils.database_helpers import safe_database_operation

# Module-level logger
logger = get_module_logger(__name__)


class EncryptionService:
    """Enhanced service for encrypting and decrypting sensitive configuration data"""

    # Length of the random PBKDF2 salt stored in ENC:v2 values
    SALT_BYTES = 16

    def __init__(self, master_key: Optional[str] = None):
        self._master_key = master_key or self._get_or_create_master_key()
        # Random salt for values this instance encrypts; it travels inside
        # each ENC:v2 value, so nothing extra has to be persisted
        self._salt = secrets.token_bytes(self.SALT_BYTES)
        # Fernet ciphers derived from the master key, cached per salt
        self._ciphers: Dict[bytes, Fernet] = {}

    @staticmethod
    def _get_or_create_master_key() -> str:
        """Get master key from environment, file, or create a new one"""
        # Priority order: ENV variable -> config file -> generate new

        # Try environment variable first
        master_key = os.environ.get("TB_MASTER_KEY")
        if master_key:
            logger.debug("Master key loaded from environment variable")
            return master_key

        # Try to get Flask app root path if available
        try:
            from flask import current_app

            app_root = current_app.root_path
        except (ImportError, RuntimeError):
            # Fallback to calculating from current file
            app_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # Try plain text key file first (most common)
        key_file_paths = [
            os.path.join(app_root, "secrets", "tb_master_key"),
        ]
        for key_file_path in key_file_paths:
            if os.path.exists(key_file_path):
                try:
                    with open(key_file_path, "r") as f:
                        master_key = f.read().strip()
                        if master_key:
                            logger.debug(f"Master key loaded from {key_file_path}")
                            return master_key
                except Exception as e:
                    logger.warning(f"Failed to read key file {key_file_path}: {e}")

        # Generate new key as last resort
        master_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()

        # Enhanced warning with actionable instructions
        logger.warning(
            "⚠️  ENCRYPTION KEY WARNING ⚠️\n"
            "No master key found. Generated temporary key for this session.\n"
            "🔧 TO FIX THIS:\n"
            "1. Set environment variable: export TB_MASTER_KEY='your_key_here'\n"
            "2. Or create config file with your key\n"
            "3. Persist a generated key BEFORE this warning appears — this session's key is not logged and will be lost on restart.\n"
            "⚠️  Data encrypted with this key will be LOST if app restarts without setting the key!"
        )

        logger.info("Master key generated (not logged for security)")

        return master_key

    def _cipher_for_salt(self, salt: bytes) -> Fernet:
        """Get (deriving once, then caching) the cipher for a salt"""
        cipher = self._ciphers.get(salt)
        if cipher is None:
            master_key_bytes = self._master_key.encode()

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,  # OWASP recommended minimum
            )

            key = base64.urlsafe_b64encode(kdf.derive(master_key_bytes))
            cipher = Fernet(key)
            self._ciphers[salt] = cipher

        return cipher

    @staticmethod
    def _legacy_salt() -> bytes:
        """The fixed salt that ENC:v1 and bare ENC: values were written with"""
        app_context = os.environ.get("TB_ID", "tb_default")
        return hashlib.sha256(f"{app_context}_salt_2024".encode()).digest()[:16]

    def _get_cipher_suite(self) -> Fernet:
        """Get the cipher for legacy (fixed-salt) values"""
        return self._cipher_for_salt(self._legacy_salt())

    def encrypt_value(self, value: str) -> str:
        """
        Encrypt a sensitive value with enhanced error handling
        """
        if not value:
            return value

        try:
            cipher_suite = self._cipher_for_salt(self._salt)
            encrypted_bytes = cipher_suite.encrypt(value.encode())
            encrypted_b64 = base64.urlsafe_b64encode(encrypted_bytes).decode()
            salt_b64 = base64.urlsafe_b64encode(self._salt).decode()

            # Versioned prefix; v2 carries the random salt it was keyed with
            return f"ENC:v2:{salt_b64}:{encrypted_b64}"

        except (ValueError, TypeError) as e:
            logger.error(f"Invalid input for encryption: {e}")
            raise EncryptionDataError(f"Invalid input for encryption: {e}") from e
        except (OSError, RuntimeError) as e:
            logger.error(f"System error during encryption: {e}")
            raise EncryptionError(f"System error during encryption: {e}") from e
        except Exception as e:
            logger.error(f"Unexpected error during encryption: {e}")
            raise EncryptionError(f"Encryption failed: {e}") from e

    def decrypt_value(self, encrypted_value: str) -> str:
        """
        Decrypt a sensitive value with version support
        """
        if not encrypted_value:
            return encrypted_value

        # Check if value is encrypted
        if not encrypted_value.startswith("ENC:"):
            return encrypted_value  # Not encrypted, return as-is

        try:
            # Handle versioned encryption
            parts = encrypted_value.split(":")
            if len(parts) == 4 and parts[1] == "v2":
                salt = base64.urlsafe_b64decode(parts[2].encode())
                if len(salt) != self.SALT_BYTES:
                    raise ValueError("Invalid salt length in encrypted value")
                encrypted_b64 = parts[3]
                cipher_suite = self._cipher_for_salt(salt)
            elif len(parts) >= 3 and parts[1] == "v1":
                encrypted_b64 = ":".join(parts[2:])  # Handle colons in encrypted data
                cipher_suite = self._get_cipher_suite()
            else:
                # Legacy format (ENC:data)
                encrypted_b64 = encrypted_value[4:]
                cipher_suite = self._get_cipher_suite()

            encrypted_bytes = base64.urlsafe_b64decode(encrypted_b64.encode())

            decrypted_bytes = cipher_suite.decrypt(encrypted_bytes)

            return decrypted_bytes.decode()

        except Exception as e:
            logger.error(f"Failed to decrypt value: {e}")
            raise EncryptionError(f"Decryption failed: {e}")

    @staticmethod
    def is_encrypted(value: str) -> bool:
        """Check if a value is encrypted"""
        return isinstance(value, str) and value.startswith("ENC:")

    @staticmethod
    def needs_reencryption(value: Any) -> bool:
        """True for values encrypted with the legacy fixed salt"""
        return EncryptionService.is_encrypted(value) and not value.startswith(
            "ENC:v2:"
        )

    def _reencrypt_legacy_tree(self, node: Any) -> tuple:
        """Re-encrypt legacy values anywhere in a JSON-like structure.

        Returns (new_node, count). Raises if any legacy value cannot be
        decrypted, so the caller can abandon the whole migration.
        """
        if isinstance(node, dict):
            count = 0
            result = {}
            for key, value in node.items():
                result[key], n = self._reencrypt_legacy_tree(value)
                count += n
            return result, count
        if isinstance(node, list):
            count = 0
            result = []
            for value in node:
                new_value, n = self._reencrypt_legacy_tree(value)
                result.append(new_value)
                count += n
            return result, count
        if self.needs_reencryption(node):
            return self.encrypt_value(self.decrypt_value(node)), 1
        return node, 0

    def migrate_legacy_values(self) -> Dict[str, Any]:
        """Re-encrypt every legacy (fixed-salt) value with a random salt.

        Covers TAK server certificate passwords and every encrypted value
        in stream plugin configs. All or nothing: if any legacy value
        cannot be decrypted, nothing is committed and legacy values stay
        readable. Safe to run repeatedly.
        """
        from database import db
        from models.stream import Stream
        from models.tak_server import TakServer

        migrated = 0
        try:
            for server in TakServer.query.filter(
                TakServer.cert_password.isnot(None)
            ).all():
                if self.needs_reencryption(server.cert_password):
                    server.cert_password = self.encrypt_value(
                        self.decrypt_value(server.cert_password)
                    )
                    migrated += 1

            for stream in Stream.query.filter(
                Stream.plugin_config.isnot(None)
            ).all():
                if "ENC:" not in stream.plugin_config:
                    continue
                config, count = self._reencrypt_legacy_tree(
                    json.loads(stream.plugin_config)
                )
                if count:
                    stream.plugin_config = json.dumps(config)
                    migrated += count

            if migrated:
                db.session.commit()
                logger.info(
                    f"Re-encrypted {migrated} legacy value(s) with a random salt"
                )
            return {"success": True, "migrated": migrated}

        except Exception as e:
            db.session.rollback()
            logger.error(
                f"Legacy encryption migration failed; no values changed and "
                f"legacy values remain readable: {e}"
            )
            return {"success": False, "migrated": 0, "error": str(e)}

    def encrypt_config(
        self, config: Dict[str, Any], sensitive_fields: list
    ) -> Dict[str, Any]:
        """
        Encrypt sensitive fields in a configuration dictionary with validation
        """
        if not isinstance(config, dict):
            raise ValueError("Config must be a dictionary")

        encrypted_config = config.copy()

        for field_name in sensitive_fields:
            if field_name in encrypted_config:
                value = encrypted_config[field_name]
                if value and not EncryptionService.is_encrypted(str(value)):
                    try:
                        encrypted_config[field_name] = self.encrypt_value(str(value))
                        logger.debug(f"Encrypted field: {field_name}")
                    except Exception as e:
                        logger.error(f"Failed to encrypt field '{field_name}': {e}")
                        raise

        return encrypted_config

    def decrypt_config(
        self, config: Dict[str, Any], sensitive_fields: list
    ) -> Dict[str, Any]:
        """
        Decrypt sensitive fields in a configuration dictionary with validation
        """
        if not isinstance(config, dict):
            raise ValueError("Config must be a dictionary")

        decrypted_config = config.copy()

        for field_name in sensitive_fields:
            if field_name in decrypted_config:
                value = decrypted_config[field_name]
                if value:
                    try:
                        decrypted_config[field_name] = self.decrypt_value(str(value))
                        logger.debug(f"Decrypted field: {field_name}")
                    except Exception as e:
                        logger.error(f"Failed to decrypt field '{field_name}': {e}")
                        # Keep original value if decryption fails
                        continue

        return decrypted_config

    def rotate_database_keys(self, new_master_key: str) -> Dict[str, Any]:
        """
        Rotate encryption keys for database records
        """
        try:
            import json

            from database import db
            from models.stream import Stream
            from models.tak_server import TakServer
            from plugins.plugin_manager import get_plugin_manager

            rotated_count = 0
            errors = []

            # Create new service with new key
            new_service = EncryptionService(new_master_key)

            # 1. Rotate TAK server certificate passwords
            servers = TakServer.query.filter(TakServer.cert_password.isnot(None)).all()
            for server in servers:
                try:
                    # Decrypt with current key
                    old_password = self.decrypt_value(server.cert_password)

                    # Encrypt with new key
                    new_encrypted_password = new_service.encrypt_value(old_password)

                    # Update the database record
                    server.cert_password = new_encrypted_password
                    rotated_count += 1

                except Exception as e:
                    error_msg = (
                        f"Failed to rotate certificate password for server {server.name} "
                        f"(ID: {server.id}): {e}"
                    )
                    errors.append(error_msg)
                    logger.error(error_msg)

            # 2. Rotate stream plugin passwords
            streams = Stream.query.filter(Stream.plugin_config.isnot(None)).all()
            plugin_manager = get_plugin_manager()

            for stream in streams:
                try:
                    if not stream.plugin_config:
                        continue

                    # Get plugin metadata to identify sensitive fields
                    metadata = plugin_manager.get_plugin_metadata(stream.plugin_type)
                    if not metadata:
                        continue

                    # Get list of sensitive fields
                    sensitive_fields = []
                    for field_data in metadata.get("config_fields", []):
                        if isinstance(field_data, dict) and field_data.get("sensitive"):
                            sensitive_fields.append(field_data["name"])
                        elif hasattr(field_data, "sensitive") and field_data.sensitive:
                            sensitive_fields.append(field_data.name)

                    if not sensitive_fields:
                        continue

                    # Get current config and decrypt sensitive fields
                    current_config = stream.get_plugin_config()

                    # Re-encrypt sensitive fields with new key
                    rotated_config = new_service.encrypt_config(
                        current_config, sensitive_fields
                    )

                    # Update the stream's plugin config
                    stream.plugin_config = json.dumps(rotated_config)
                    rotated_count += 1

                except Exception as e:
                    error_msg = (
                        f"Failed to rotate plugin passwords for stream {stream.name} "
                        f"(ID: {stream.id}): {e}"
                    )
                    errors.append(error_msg)
                    logger.error(error_msg)

            # Commit all changes
            if rotated_count > 0:
                db.session.commit()

            return {
                "success": True,
                "message": f"Successfully rotated {rotated_count} encrypted passwords",
                "rotated_count": rotated_count,
                "errors": errors,
            }

        except Exception as e:
            logger.error(f"Database key rotation failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "rotated_count": 0,
                "errors": [str(e)],
            }

    def rotate_key(
        self, new_master_key: str, config_data: Dict[str, Any], sensitive_fields: list
    ) -> Dict[str, Any]:
        """
        Rotate encryption key by decrypting with old key and encrypting with new key
        """
        try:
            # Decrypt with current key
            decrypted_data = self.decrypt_config(config_data, sensitive_fields)

            # Create new service with new key
            new_service = EncryptionService(new_master_key)

            # Encrypt with new key
            rotated_data = new_service.encrypt_config(decrypted_data, sensitive_fields)

            logger.info("Key rotation completed successfully")
            return rotated_data

        except Exception as e:
            logger.error(f"Key rotation failed: {e}")
            raise EncryptionError(f"Key rotation failed: {e}")

    @staticmethod
    def hash_password(password: str, salt: Optional[bytes] = None) -> tuple:
        """
        Hash a password with salt using enhanced security
        """
        if salt is None:
            salt = secrets.token_bytes(32)

        # Use higher iteration count for better security
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200000,  # Increased from 100k
        )

        hashed = kdf.derive(password.encode())
        return (
            base64.urlsafe_b64encode(hashed).decode(),
            base64.urlsafe_b64encode(salt).decode(),
        )

    @staticmethod
    def verify_password(password: str, hashed_password: str, salt: str) -> bool:
        """
        Verify a password against its hash with timing attack protection
        """
        try:
            salt_bytes = base64.urlsafe_b64decode(salt.encode())
            expected_hash = base64.urlsafe_b64decode(hashed_password.encode())

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt_bytes,
                iterations=200000,  # Match hash_password
            )

            try:
                kdf.verify(password.encode(), expected_hash)
                return True
            except InvalidKey:
                return False

        except (binascii.Error, ValueError, TypeError) as e:
            logger.error(f"Error verifying password: {e}")
            return False

    def health_check(self) -> Dict[str, Any]:
        """
        Perform encryption service health check
        """
        try:
            test_value = "health_check_test"
            encrypted = self.encrypt_value(test_value)
            decrypted = self.decrypt_value(encrypted)

            return {
                "status": "healthy" if decrypted == test_value else "unhealthy",
                "has_master_key": bool(self._master_key),
                "encryption_working": decrypted == test_value,
                "key_source": self._get_key_source(),
            }
        except Exception as e:
            return {
                "status": "unhealthy",
                "error": str(e),
                "has_master_key": bool(self._master_key),
                "encryption_working": False,
            }

    @staticmethod
    def _get_key_source() -> str:
        """Identify where the master key came from"""
        if os.environ.get("TB_MASTER_KEY"):
            return "environment_variable"

        # Try to get Flask app root path if available
        try:
            from flask import current_app

            app_root = current_app.root_path
        except (ImportError, RuntimeError):
            # Fallback to calculating from current file
            app_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # Try plain text key file first (most common)
        key_file_paths = [
            os.path.join(app_root, "secrets", "master_key.txt"),
        ]
        for key_file_path in key_file_paths:
            if os.path.exists(key_file_path):
                try:
                    with open(key_file_path, "r") as f:
                        master_key = f.read().strip()
                        if master_key:
                            logger.debug(f"Master key loaded from {key_file_path}")
                            return master_key
                except Exception as e:
                    logger.warning(f"Failed to read key file {key_file_path}: {e}")

        return "generated"


# Global encryption service instance
encryption_service = EncryptionService()


def get_encryption_service():
    """
    Get the encryption service instance.
    Check Flask app context first, then fall back to global.
    """
    try:
        from flask import current_app, has_app_context

        if has_app_context() and hasattr(current_app, "encryption_service"):
            return current_app.encryption_service
    except (ImportError, RuntimeError):
        # Flask not available or no app context
        pass

    # Fallback to global instance for CLI/standalone use
    return encryption_service


# Enhanced base plugin class with encryption support
class EncryptedConfigMixin:
    """Mixin to add encryption support to plugin configurations"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.encryption_service = EncryptionService()

    def get_sensitive_fields(self) -> list:
        """Get list of sensitive field names from plugin metadata"""

        # Expects self.get_config_fields() to be provided by the base class
        sensitive_fields = []
        config_fields = self.get_config_fields()

        for field in config_fields:
            if hasattr(field, "sensitive") and field.sensitive:
                sensitive_fields.append(field.name)

        return sensitive_fields

    def encrypt_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Encrypt sensitive fields in configuration"""
        sensitive_fields = self.get_sensitive_fields()
        return self.encryption_service.encrypt_config(config, sensitive_fields)

    def decrypt_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Decrypt sensitive fields in configuration"""
        sensitive_fields = self.get_sensitive_fields()
        return self.encryption_service.decrypt_config(config, sensitive_fields)

    def get_plugin_config(self) -> Dict[str, Any]:
        """Get plugin configuration with sensitive fields decrypted"""
        if hasattr(self, "config"):
            return self.decrypt_config(self.config)
        return {}
