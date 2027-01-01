"""Authenticated encryption using AES-256-GCM."""
import base64
import binascii
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = b"SBX1"
_NONCE_SIZE = 12
MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
MAX_PASSWORD_BYTES = 1024
MAX_AAD_BYTES = 64 * 1024
# Largest supported header, nonce and authentication tag together.
_MAX_TOKEN_CHARS = ((MAX_PLAINTEXT_BYTES + 48 + 2) // 3) * 4


class DecryptionError(ValueError):
    """The token is invalid or could not be authenticated."""


def generate_key() -> bytes:
    """Generate a secret 256-bit key. Store it securely."""
    return AESGCM.generate_key(bit_length=256)


def _cipher(key: bytes) -> AESGCM:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    return AESGCM(key)


def _check_data(data: bytes) -> None:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise ValueError("data exceeds the 16 MiB limit")


def _decode_token(token: str) -> bytes:
    if not isinstance(token, str) or len(token) > _MAX_TOKEN_CHARS:
        raise DecryptionError("Invalid encrypted token")
    try:
        raw = base64.b64decode(token.encode("ascii"), altchars=b"-_", validate=True)
    except (UnicodeError, binascii.Error, ValueError) as exc:
        raise DecryptionError("Invalid encrypted token") from exc
    # Require the same URL-safe encoding that encrypt() produces.
    if base64.urlsafe_b64encode(raw).decode("ascii") != token:
        raise DecryptionError("Invalid encrypted token")
    return raw


def encrypt(data: bytes, key: bytes) -> str:
    """Encrypt bytes and return a URL-safe base64 token."""
    cipher = _cipher(key)
    _check_data(data)
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = cipher.encrypt(nonce, data, _VERSION)
    return base64.urlsafe_b64encode(_VERSION + nonce + ciphertext).decode("ascii")


def decrypt(token: str, key: bytes) -> bytes:
    """Authenticate and decrypt a token. Raises DecryptionError on failure."""
    cipher = _cipher(key)
    raw = _decode_token(token)
    if not len(_VERSION) + _NONCE_SIZE + 16 <= len(raw) <= len(_VERSION) + _NONCE_SIZE + 16 + MAX_PLAINTEXT_BYTES or not raw.startswith(_VERSION):
        raise DecryptionError("Invalid encrypted token")
    nonce = raw[4:4 + _NONCE_SIZE]
    ciphertext = raw[4 + _NONCE_SIZE:]
    try:
        return cipher.decrypt(nonce, ciphertext, _VERSION)
    except InvalidTag as exc:
        raise DecryptionError("Invalid encrypted token") from exc


def rotate_key(token: str, old_key: bytes, new_key: bytes) -> str:
    """Authenticate a key token and re-encrypt it with a different key.

    The returned token uses a fresh nonce. Keep the old key until all stored
    tokens have been migrated and verified.
    """
    _cipher(old_key)
    _cipher(new_key)
    if hmac.compare_digest(old_key, new_key):
        raise ValueError("new key must differ from old key")
    return encrypt(decrypt(token, old_key), new_key)


def encrypt_text(text: str, key: bytes) -> str:
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    # UTF-8 uses at least one byte per character. Reject huge inputs before encoding.
    if len(text) > MAX_PLAINTEXT_BYTES:
        raise ValueError("data exceeds the 16 MiB limit")
    return encrypt(text.encode("utf-8"), key)


def decrypt_text(token: str, key: bytes) -> str:
    return decrypt(token, key).decode("utf-8")


# Password tokens use a separate format and fixed, versioned KDF parameters.
_PASSWORD_VERSION = b"SBP1"
_SALT_SIZE = 16


def _password_key(password: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    if not isinstance(password, str) or not password:
        raise ValueError("password must be a nonempty string")
    if len(password) > MAX_PASSWORD_BYTES:
        raise ValueError("password exceeds the 1024 byte limit")
    encoded = password.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("password exceeds the 1024 byte limit")
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(encoded)


def encrypt_with_password(data: bytes, password: str) -> str:
    """Encrypt bytes using a password-derived key and a fresh random salt."""
    _check_data(data)
    salt = os.urandom(_SALT_SIZE)
    nonce = os.urandom(_NONCE_SIZE)
    header = _PASSWORD_VERSION + salt
    key = _password_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return base64.urlsafe_b64encode(header + nonce + ciphertext).decode("ascii")


def decrypt_with_password(token: str, password: str) -> bytes:
    """Decrypt a password token. Wrong passwords and tampering raise DecryptionError."""
    raw = _decode_token(token)
    header_size = len(_PASSWORD_VERSION) + _SALT_SIZE
    if (not raw.startswith(_PASSWORD_VERSION)
            or not header_size + _NONCE_SIZE + 16 <= len(raw) <= header_size + _NONCE_SIZE + 16 + MAX_PLAINTEXT_BYTES):
        raise DecryptionError("Invalid encrypted token")
    header = raw[:header_size]
    salt = header[len(_PASSWORD_VERSION):]
    nonce = raw[header_size:header_size + _NONCE_SIZE]
    ciphertext = raw[header_size + _NONCE_SIZE:]
    key = _password_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise DecryptionError("Invalid encrypted token") from exc


# File operations use a separate streaming format.
from .files import (decrypt_file, encrypt_file, decrypt_file_with_aad, encrypt_file_with_aad,
                    rotate_file, rotate_file_with_aad, encrypt_stream, decrypt_stream,
                    encrypt_stream_with_aad, decrypt_stream_with_aad)


# SBX2 authenticates caller-supplied context without storing it in the token.
MAX_AAD_BYTES = 64 * 1024
_AAD_VERSION = b"SBX2"


def _aad_header(associated_data: bytes) -> bytes:
    if not isinstance(associated_data, bytes):
        raise TypeError("associated data must be bytes")
    if len(associated_data) > MAX_AAD_BYTES:
        raise ValueError("associated data exceeds the 64 KiB limit")
    return _AAD_VERSION + len(associated_data).to_bytes(4, "big") + associated_data


def encrypt_with_aad(data: bytes, key: bytes, associated_data: bytes) -> str:
    """Encrypt bytes, authenticating external context supplied again at decryption."""
    cipher = _cipher(key)
    _check_data(data)
    header = _aad_header(associated_data)
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = cipher.encrypt(nonce, data, header)
    return base64.urlsafe_b64encode(_AAD_VERSION + nonce + ciphertext).decode("ascii")


def _decode_aad_token(token: str) -> bytes:
    raw = _decode_token(token)
    if not (raw.startswith(_AAD_VERSION)
            and 4 + _NONCE_SIZE + 16 <= len(raw) <= 4 + _NONCE_SIZE + 16 + MAX_PLAINTEXT_BYTES):
        raise DecryptionError("Invalid encrypted token")
    return raw


def _open_aad(raw: bytes, key: bytes, associated_data: bytes) -> bytes:
    cipher = _cipher(key)
    header = _aad_header(associated_data)
    try:
        return cipher.decrypt(raw[4:4 + _NONCE_SIZE], raw[4 + _NONCE_SIZE:], header)
    except InvalidTag as exc:
        raise DecryptionError("Invalid encrypted token") from exc


def decrypt_with_aad(token: str, key: bytes, associated_data: bytes) -> bytes:
    """Authenticate an SBX2 token using the exact original context."""
    return _open_aad(_decode_aad_token(token), key, associated_data)


def rotate_key_with_aad(token: str, old_key: bytes, new_key: bytes, associated_data: bytes) -> str:
    """Rotate an SBX2 token while preserving its external context."""
    _cipher(old_key)
    _cipher(new_key)
    if hmac.compare_digest(old_key, new_key):
        raise ValueError("new key must differ from old key")
    return encrypt_with_aad(decrypt_with_aad(token, old_key, associated_data), new_key, associated_data)

from .keyring import Keyring
from .envelope import (KeyWrapper, LocalKeyWrapper, encrypt_envelope,
                       decrypt_envelope, rewrap_envelope)
from .protected_key import protect_key, unprotect_key
