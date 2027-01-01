"""Envelope encryption with a pluggable authenticated key wrapper."""
import base64
import binascii
from typing import Protocol

from . import (MAX_AAD_BYTES, _MAX_TOKEN_CHARS, DecryptionError, decrypt_with_aad,
               _decode_aad_token, _open_aad, encrypt_with_aad, generate_key)

MAX_WRAPPED_KEY_BYTES = 8192
_DOMAIN = b"KivoSeal/envelope/v1\x00"


class KeyWrapper(Protocol):
    """Wrap and unwrap keys while authenticating the supplied context."""

    def wrap_key(self, key: bytes, context: bytes) -> bytes: ...
    def unwrap_key(self, wrapped: bytes, context: bytes) -> bytes: ...


class LocalKeyWrapper:
    """Wrap data keys using a local 32-byte key encryption key."""

    def __init__(self, key: bytes):
        from . import _cipher
        _cipher(key)
        self._key = key

    def wrap_key(self, key: bytes, context: bytes) -> bytes:
        return encrypt_with_aad(key, self._key, context).encode("ascii")

    def unwrap_key(self, wrapped: bytes, context: bytes) -> bytes:
        try:
            return decrypt_with_aad(wrapped.decode("ascii"), self._key, context)
        except UnicodeError as exc:
            raise DecryptionError("Invalid encrypted token") from exc


def _context(kind: bytes, aad: bytes) -> bytes:
    if not isinstance(aad, bytes):
        raise TypeError("associated data must be bytes")
    prefix = _DOMAIN + kind + b"\x00"
    if len(prefix) + len(aad) > MAX_AAD_BYTES:
        raise ValueError("envelope context exceeds the 64 KiB limit")
    return prefix + aad


def _split(token: str) -> tuple[bytes, str]:
    if not isinstance(token, str) or len(token) > _MAX_TOKEN_CHARS + 10930:
        raise DecryptionError("Invalid encrypted token")
    parts = token.split(".", 2)
    if len(parts) != 3 or parts[0] != "KSE1" or len(parts[1]) > 10924:
        raise DecryptionError("Invalid encrypted token")
    try:
        wrapped = base64.b64decode(parts[1].encode("ascii"), altchars=b"-_", validate=True)
    except (UnicodeError, binascii.Error, ValueError) as exc:
        raise DecryptionError("Invalid encrypted token") from exc
    if not wrapped or len(wrapped) > MAX_WRAPPED_KEY_BYTES or base64.urlsafe_b64encode(wrapped).decode() != parts[1]:
        raise DecryptionError("Invalid encrypted token")
    return wrapped, parts[2]


def _pack(wrapped: bytes, payload: str) -> str:
    if not isinstance(wrapped, bytes) or not 0 < len(wrapped) <= MAX_WRAPPED_KEY_BYTES:
        raise ValueError("wrapped key must contain 1–8192 bytes")
    return "KSE1." + base64.urlsafe_b64encode(wrapped).decode("ascii") + "." + payload


def encrypt_envelope(data: bytes, wrapper: KeyWrapper, associated_data: bytes = b"") -> str:
    """Encrypt with a fresh data key and wrap that key using the supplied wrapper."""
    wrap_context = _context(b"wrap", associated_data)
    data_context = _context(b"data", associated_data)
    key = generate_key()
    payload = encrypt_with_aad(data, key, data_context)
    return _pack(wrapper.wrap_key(key, wrap_context), payload)


def decrypt_envelope(token: str, wrapper: KeyWrapper, associated_data: bytes = b"") -> bytes:
    """Unwrap the data key and authenticate the encrypted payload."""
    wrapped, payload = _split(token)
    raw = _decode_aad_token(payload)
    wrap_context = _context(b"wrap", associated_data)
    data_context = _context(b"data", associated_data)
    key = wrapper.unwrap_key(wrapped, wrap_context)
    if not isinstance(key, bytes) or len(key) != 32:
        raise DecryptionError("Invalid encrypted token")
    return _open_aad(raw, key, data_context)


def rewrap_envelope(token: str, old_wrapper: KeyWrapper, new_wrapper: KeyWrapper,
                    associated_data: bytes = b"") -> str:
    """Verify the payload and wrap its data key with a new wrapper."""
    wrapped, payload = _split(token)
    raw = _decode_aad_token(payload)
    context = _context(b"wrap", associated_data)
    data_context = _context(b"data", associated_data)
    key = old_wrapper.unwrap_key(wrapped, context)
    if not isinstance(key, bytes) or len(key) != 32:
        raise DecryptionError("Invalid encrypted token")
    _open_aad(raw, key, data_context)
    return _pack(new_wrapper.wrap_key(key, context), payload)
