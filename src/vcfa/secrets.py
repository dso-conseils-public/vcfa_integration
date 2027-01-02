"""Encryption key and encrypted refresh tokens for the VCFA package.

La cle Fernet provient de la variable d'environnement VCFA_ENCRYPTION_KEY ou,
quand le package tourne dans la base OAP, de la table app_secrets (cle
'fernet_key' partagee). Plus de lecture dans un coffre de secrets externe.
"""

import os
import hashlib
import hmac
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Connection

PREFIX = "oap-vcfa-v1:"
ENV_KEY_NAME = "VCFA_ENCRYPTION_KEY"
DB_SECRET_NAME = "fernet_key"


class EncryptionKeyNotFound(RuntimeError):
    """Aucune cle de chiffrement disponible (ni env, ni base)."""


def _cipher_from_key(key: str) -> Fernet:
    if not isinstance(key, str) or not key.strip():
        raise EncryptionKeyNotFound("VCFA encryption key is missing")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise RuntimeError("VCFA encryption key is invalid") from error


def load_encryption_key() -> str:
    """Cle de chiffrement : variable d'environnement, puis table app_secrets."""
    key = os.environ.get(ENV_KEY_NAME, "").strip()
    if key:
        return key
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if database_url:
        engine = create_engine(database_url)
        try:
            with engine.connect() as connection:
                if inspect(connection).has_table("app_secrets"):
                    row = connection.execute(
                        text("SELECT value FROM app_secrets WHERE name = :name"),
                        {"name": DB_SECRET_NAME},
                    ).first()
                    if row is not None:
                        return row[0]
        finally:
            engine.dispose()
    raise EncryptionKeyNotFound(
        f"VCFA encryption key is missing: set {ENV_KEY_NAME} or provision the "
        f"app_secrets table (name '{DB_SECRET_NAME}')"
    )


def persist_encryption_key(connection: Connection, key: str) -> bool:
    """Persiste la cle dans app_secrets si la table existe. Retourne False sinon."""
    if not inspect(connection).has_table("app_secrets"):
        return False
    existing = connection.execute(
        text("SELECT value FROM app_secrets WHERE name = :name"),
        {"name": DB_SECRET_NAME},
    ).first()
    if existing is None:
        connection.execute(
            text("INSERT INTO app_secrets (name, value) VALUES (:name, :value)"),
            {"name": DB_SECRET_NAME, "value": key},
        )
        connection.commit()
    return True


@lru_cache(maxsize=1)
def get_vcfa_cipher() -> Fernet:
    return _cipher_from_key(load_encryption_key())


@lru_cache(maxsize=1)
def _fingerprint_key() -> bytes:
    key = load_encryption_key()
    _cipher_from_key(key)
    return key.encode("ascii")


def token_fingerprint(value: str) -> str:
    return hmac.new(_fingerprint_key(), b"vcfa-token-ownership\0" + value.encode("utf-8"), hashlib.sha256).hexdigest()


def clear_key_cache() -> None:
    get_vcfa_cipher.cache_clear()
    _fingerprint_key.cache_clear()


def encrypt_refresh_token(value: str) -> str:
    return PREFIX + get_vcfa_cipher().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_refresh_token(value: str) -> str:
    if not isinstance(value, str) or not value.startswith(PREFIX):
        raise RuntimeError("VCFA refresh token is not encrypted")
    try:
        return get_vcfa_cipher().decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError) as error:
        raise RuntimeError("VCFA refresh token cannot be decrypted") from error


def initialize_key(connection: Connection) -> None:
    existing = connection.execute(text(
        "SELECT c.refresh_token FROM integrations i LEFT JOIN vcfa_credentials c "
        "ON c.integration_type = i.integration_type AND c.instance_id = i.id "
        "WHERE i.integration_type = 'vcfa'"
    )).scalars().all()
    try:
        key = load_encryption_key()
    except EncryptionKeyNotFound:
        if existing:
            raise RuntimeError("VCFA encryption key missing for existing integrations") from None
        if os.environ.get("OAP_REQUIRE_PROVISIONED_PACKAGE_KEYS") == "true":
            raise RuntimeError(
                f"VCFA encryption key must be provisioned ({ENV_KEY_NAME} or app_secrets)"
            ) from None
        key = Fernet.generate_key().decode("ascii")
        if not persist_encryption_key(connection, key):
            raise RuntimeError(
                f"No app_secrets table to persist a generated key: set {ENV_KEY_NAME} instead"
            ) from None
    cipher = _cipher_from_key(key)
    for encrypted in existing:
        if not isinstance(encrypted, str) or not encrypted.startswith(PREFIX):
            raise RuntimeError("VCFA credentials are missing or not encrypted")
        try:
            cipher.decrypt(encrypted[len(PREFIX):].encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeError) as error:
            raise RuntimeError("VCFA encryption key does not match existing credentials") from error
