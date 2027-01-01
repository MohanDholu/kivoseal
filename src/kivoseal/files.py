"""Streaming encryption for files in the KSF1 format."""
import os
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import DecryptionError, MAX_AAD_BYTES

_MAGIC = b"KSF1"
_CHUNK = 1024 * 1024
_MAX_CHUNKS = 65536
_INFO = b"KivoSeal file v1"


def _file_cipher(key: bytes, salt: bytes, bound=False) -> AESGCM:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"KivoSeal file v2" if bound else _INFO).derive(key)
    return AESGCM(derived)


def _frame_params(header: bytes, index: int, size: int, associated_data=None) -> tuple[bytes, bytes]:
    counter = struct.pack(">I", index)
    aad = header + counter + struct.pack(">I", size)
    if associated_data is not None:
        aad += struct.pack(">I", len(associated_data)) + associated_data
    return b"\0" * 8 + counter, aad


def _check_context(associated_data):
    if associated_data is not None:
        if not isinstance(associated_data, bytes):
            raise TypeError("associated data must be bytes")
        if len(associated_data) > MAX_AAD_BYTES:
            raise ValueError("associated data exceeds the 64 KiB limit")


def _read_some(source, size):
    data = source.read(size)
    if data is None:
        raise BlockingIOError("stream must be blocking")
    if not isinstance(data, bytes) or len(data) > size:
        raise ValueError("stream must return at most the requested bytes")
    return data


def _read_chunk(source):
    first = _read_some(source, _CHUNK)
    if not first or len(first) == _CHUNK:
        return first
    parts = bytearray(first)
    while len(parts) < _CHUNK:
        part = _read_some(source, _CHUNK - len(parts))
        if not part:
            break
        parts.extend(part)
    return bytes(parts)


class _FullWriter:
    def __init__(self, output):
        self.output = output

    def write(self, data):
        remaining = memoryview(data)
        while remaining:
            count = self.output.write(remaining)
            if count is None:
                raise BlockingIOError("stream must be blocking")
            if not isinstance(count, int) or count <= 0 or count > len(remaining):
                raise OSError("invalid stream write")
            remaining = remaining[count:]
        return len(data)


def _read_exact(source, size: int) -> bytes:
    if size == 0:
        return b""
    first = _read_some(source, size)
    if not first:
        raise DecryptionError("Invalid encrypted file")
    if len(first) == size:
        return first
    parts = bytearray(first)
    while len(parts) < size:
        part = _read_some(source, size - len(parts))
        if not part:
            raise DecryptionError("Invalid encrypted file")
        parts.extend(part)
    return bytes(parts)


def _encrypt_stream(source, output, key: bytes, salt: bytes, associated_data=None) -> None:
    _check_context(associated_data)
    cipher = _file_cipher(key, salt, associated_data is not None)
    header = (b"KSF2" if associated_data is not None else _MAGIC) + salt
    output.write(header)
    index = 0
    while True:
        data = _read_chunk(source)
        if data and index >= _MAX_CHUNKS:
            raise ValueError("file exceeds the 64 GiB limit")
        nonce, aad = _frame_params(header, index, len(data), associated_data)
        output.write(struct.pack(">I", len(data)))
        output.write(cipher.encrypt(nonce, data, aad))
        if not data:
            return
        index += 1


def _decrypt_stream(source, output, key: bytes, associated_data=None) -> None:
    _check_context(associated_data)
    header = _read_exact(source, 36)
    if not header.startswith(b"KSF2" if associated_data is not None else _MAGIC):
        raise DecryptionError("Invalid encrypted file")
    cipher = _file_cipher(key, header[4:], associated_data is not None)
    index = 0
    while True:
        size = struct.unpack(">I", _read_exact(source, 4))[0]
        if size > _CHUNK or (size and index >= _MAX_CHUNKS):
            raise DecryptionError("Invalid encrypted file")
        ciphertext = _read_exact(source, size + 16)
        nonce, aad = _frame_params(header, index, size, associated_data)
        try:
            data = cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise DecryptionError("Invalid encrypted file") from exc
        if size == 0:
            if _read_some(source, 1):
                raise DecryptionError("Invalid encrypted file")
            return
        output.write(data)
        index += 1


def _transform_file(source, destination, key: bytes, decrypting: bool, associated_data=None) -> None:
    _check_context(associated_data)
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    destination = Path(destination)
    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")
    with open(source, "rb") as src:
        fd, temporary = tempfile.mkstemp(prefix=".kivoseal-", dir=destination.parent)
        try:
            with os.fdopen(fd, "wb") as output:
                if decrypting:
                    _decrypt_stream(src, output, key, associated_data)
                else:
                    _encrypt_stream(src, output, key, os.urandom(32), associated_data)
                output.flush()
                os.fsync(output.fileno())
            # Publish without replacing an existing destination, including in a race.
            os.link(temporary, destination)
        finally:
            os.unlink(temporary)


def encrypt_file(source, destination, key: bytes) -> None:
    """Encrypt a file to a new path. The destination must not exist."""
    _transform_file(source, destination, key, False)


def decrypt_file(source, destination, key: bytes) -> None:
    """Authenticate and decrypt a file to a new path. Never overwrite a file."""
    _transform_file(source, destination, key, True)

def encrypt_file_with_aad(source, destination, key: bytes, associated_data: bytes) -> None:
    """Encrypt a file as KSF2, authenticating external context."""
    if associated_data is None:
        raise TypeError("associated data must be bytes")
    _transform_file(source, destination, key, False, associated_data)


def decrypt_file_with_aad(source, destination, key: bytes, associated_data: bytes) -> None:
    """Authenticate and decrypt a KSF2 file using the original context."""
    if associated_data is None:
        raise TypeError("associated data must be bytes")
    _transform_file(source, destination, key, True, associated_data)


class _ReencryptWriter:
    """Write authenticated plaintext frames directly to a new encrypted stream."""

    def __init__(self, output, key, associated_data):
        self.output = output
        self.context = associated_data
        salt = os.urandom(32)
        self.header = (b"KSF2" if associated_data is not None else _MAGIC) + salt
        self.cipher = _file_cipher(key, salt, associated_data is not None)
        self.index = 0
        output.write(self.header)

    def _frame(self, data):
        nonce, aad = _frame_params(self.header, self.index, len(data), self.context)
        self.output.write(struct.pack(">I", len(data)))
        self.output.write(self.cipher.encrypt(nonce, data, aad))

    def write(self, data):
        if not data:
            return 0
        if len(data) > _CHUNK or self.index >= _MAX_CHUNKS:
            raise ValueError("file exceeds the 64 GiB limit")
        self._frame(data)
        self.index += 1
        return len(data)

    def finish(self):
        self._frame(b"")


def _rotate_file(source, destination, old_key, new_key, associated_data):
    import hmac

    _check_context(associated_data)
    if not all(isinstance(k, bytes) and len(k) == 32 for k in (old_key, new_key)):
        raise ValueError("keys must be 32 bytes")
    if hmac.compare_digest(old_key, new_key):
        raise ValueError("new key must differ from old key")
    destination = Path(destination)
    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")
    with open(source, "rb") as src:
        fd, temporary = tempfile.mkstemp(prefix=".kivoseal-", dir=destination.parent)
        try:
            with os.fdopen(fd, "wb") as output:
                writer = _ReencryptWriter(output, new_key, associated_data)
                _decrypt_stream(src, writer, old_key, associated_data)
                writer.finish()
                output.flush()
                os.fsync(output.fileno())
            os.link(temporary, destination)
        finally:
            os.unlink(temporary)


def rotate_file(source, destination, old_key: bytes, new_key: bytes) -> None:
    """Rotate a KSF1 file to a new path without writing plaintext to disk."""
    _rotate_file(source, destination, old_key, new_key, None)


def rotate_file_with_aad(source, destination, old_key: bytes, new_key: bytes,
                         associated_data: bytes) -> None:
    """Rotate a KSF2 file while preserving its external context."""
    if associated_data is None:
        raise TypeError("associated data must be bytes")
    _rotate_file(source, destination, old_key, new_key, associated_data)

def encrypt_stream(source, destination, key: bytes) -> None:
    """Encrypt blocking binary streams as KSF1. Output may be partial on error."""
    _encrypt_stream(source, _FullWriter(destination), key, os.urandom(32))


def decrypt_stream(source, destination, key: bytes) -> None:
    """Decrypt KSF1. Discard output if an error occurs before completion."""
    _decrypt_stream(source, _FullWriter(destination), key)


def encrypt_stream_with_aad(source, destination, key: bytes, associated_data: bytes) -> None:
    """Encrypt blocking binary streams as KSF2 with external context."""
    if associated_data is None:
        raise TypeError("associated data must be bytes")
    _encrypt_stream(source, _FullWriter(destination), key, os.urandom(32), associated_data)


def decrypt_stream_with_aad(source, destination, key: bytes, associated_data: bytes) -> None:
    """Decrypt KSF2. Discard output if an error occurs before completion."""
    if associated_data is None:
        raise TypeError("associated data must be bytes")
    _decrypt_stream(source, _FullWriter(destination), key, associated_data)
