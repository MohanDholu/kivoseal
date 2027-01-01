"""Password-protected key files shared with the Go implementation."""
from . import DecryptionError, encrypt_with_password, decrypt_with_password

_MAGIC = b"KVP1\n"
_SIZE = 117


def protect_key(key: bytes, password: str) -> bytes:
    """Protect a 32-byte key using a passphrase and the SBP1 format."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if (not isinstance(password, str) or len(password) > 1024
            or not 12 <= len(password.encode("utf-8")) <= 1024):
        raise ValueError("passphrase must contain 12–1024 UTF-8 bytes")
    return _MAGIC + encrypt_with_password(b"KVP1" + key, password).encode("ascii")


def unprotect_key(data: bytes, password: str) -> bytes:
    """Recover a key from a KVP1 protected key file."""
    if not isinstance(data, bytes) or len(data) != _SIZE or not data.startswith(_MAGIC):
        raise DecryptionError("Invalid protected key")
    try:
        plain = decrypt_with_password(data[len(_MAGIC):].decode("ascii"), password)
    except (UnicodeError, ValueError) as exc:
        raise DecryptionError("Invalid protected key") from exc
    if len(plain) != 36 or not plain.startswith(b"KVP1"):
        raise DecryptionError("Invalid protected key")
    return plain[4:]
