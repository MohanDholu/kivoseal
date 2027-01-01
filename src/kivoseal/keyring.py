"""Key IDs and authenticated rotation for SBX2 tokens."""
import re
from collections.abc import Mapping

from . import MAX_AAD_BYTES, DecryptionError, _MAX_TOKEN_CHARS
from . import decrypt_with_aad, encrypt_with_aad

_ID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_DOMAIN = b"KivoSeal/keyring/v1\x00"


def _valid_id(key_id: str) -> bool:
    return isinstance(key_id, str) and _ID.fullmatch(key_id) is not None


def _context(key_id: str, aad: bytes) -> bytes:
    if not isinstance(aad, bytes):
        raise TypeError("associated data must be bytes")
    ident = key_id.encode("ascii")
    if len(_DOMAIN) + 1 + len(ident) + len(aad) > MAX_AAD_BYTES:
        raise ValueError("keyring context exceeds the 64 KiB limit")
    return _DOMAIN + bytes([len(ident)]) + ident + aad


class Keyring:
    """A snapshot of named 32-byte keys with one active encryption key.

    Store keys in a secure key store. Create a new keyring when keys change.
    """

    def __init__(self, keys: Mapping[str, bytes], active_id: str):
        self._keys = dict(keys)
        if not _valid_id(active_id) or active_id not in self._keys:
            raise ValueError("active key ID must exist in the keyring")
        for key_id, key in self._keys.items():
            if not _valid_id(key_id) or not isinstance(key, bytes) or len(key) != 32:
                raise ValueError("key IDs must be 1-64 ASCII letters, digits, _ or - and keys 32 bytes")
        self._active_id = active_id

    @property
    def active_id(self) -> str:
        return self._active_id

    def encrypt(self, data: bytes, associated_data: bytes = b"") -> str:
        key_id = self._active_id
        token = encrypt_with_aad(data, self._keys[key_id], _context(key_id, associated_data))
        return "KSK1." + key_id + "." + token

    def decrypt(self, token: str, associated_data: bytes = b"") -> bytes:
        if not isinstance(token, str) or len(token) > _MAX_TOKEN_CHARS + 70:
            raise DecryptionError("Invalid encrypted token")
        parts = token.split(".", 2)
        if len(parts) != 3 or parts[0] != "KSK1" or not _valid_id(parts[1]):
            raise DecryptionError("Invalid encrypted token")
        key_id = parts[1]
        if key_id not in self._keys:
            raise DecryptionError("Invalid encrypted token")
        return decrypt_with_aad(parts[2], self._keys[key_id], _context(key_id, associated_data))

    def rotate(self, token: str, associated_data: bytes = b"") -> str:
        """Authenticate and re-encrypt with the active key and a fresh nonce."""
        return self.encrypt(self.decrypt(token, associated_data), associated_data)
