"""Authenticated encryption using AES-256-GCM."""
import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = b"SBX1"
_NONCE_SIZE = 12


class DecryptionError(ValueError):
    """The token is invalid or could not be authenticated."""


def generate_key() -> bytes:
    """Generate a secret 256-bit key. Store it securely."""
    return AESGCM.generate_key(bit_length=256)


def _cipher(key: bytes) -> AESGCM:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    return AESGCM(key)


def encrypt(data: bytes, key: bytes) -> str:
    """Encrypt bytes and return a URL-safe base64 token."""
    cipher = _cipher(key)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = cipher.encrypt(nonce, data, _VERSION)
    return base64.urlsafe_b64encode(_VERSION + nonce + ciphertext).decode("ascii")


def decrypt(token: str, key: bytes) -> bytes:
    """Authenticate and decrypt a token. Raises DecryptionError on failure."""
    cipher = _cipher(key)
    try:
        raw = base64.b64decode(token.encode("ascii"), altchars=b"-_", validate=True)
    except (AttributeError, UnicodeError, binascii.Error, ValueError) as exc:
        raise DecryptionError("Invalid encrypted token") from exc
    if len(raw) < len(_VERSION) + _NONCE_SIZE + 16 or not raw.startswith(_VERSION):
        raise DecryptionError("Invalid encrypted token")
    nonce = raw[4:4 + _NONCE_SIZE]
    ciphertext = raw[4 + _NONCE_SIZE:]
    try:
        return cipher.decrypt(nonce, ciphertext, _VERSION)
    except InvalidTag as exc:
        raise DecryptionError("Invalid encrypted token") from exc


def encrypt_text(text: str, key: bytes) -> str:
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
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(
        password.encode("utf-8")
    )


def encrypt_with_password(data: bytes, password: str) -> str:
    """Encrypt bytes using a password-derived key and a fresh random salt."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    salt = os.urandom(_SALT_SIZE)
    nonce = os.urandom(_NONCE_SIZE)
    header = _PASSWORD_VERSION + salt
    key = _password_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return base64.urlsafe_b64encode(header + nonce + ciphertext).decode("ascii")


def decrypt_with_password(token: str, password: str) -> bytes:
    """Decrypt a password token. Wrong passwords and tampering raise DecryptionError."""
    try:
        raw = base64.b64decode(token.encode("ascii"), altchars=b"-_", validate=True)
    except (AttributeError, UnicodeError, binascii.Error, ValueError) as exc:
        raise DecryptionError("Invalid encrypted token") from exc
    header_size = len(_PASSWORD_VERSION) + _SALT_SIZE
    if not raw.startswith(_PASSWORD_VERSION) or len(raw) < header_size + _NONCE_SIZE + 16:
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
