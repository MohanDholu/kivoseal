"""Streaming encryption for files in the KSF1 format."""
import os
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import DecryptionError

_MAGIC = b"KSF1"
_CHUNK = 1024 * 1024
_MAX_CHUNKS = 65536
_INFO = b"KivoSeal file v1"


def _file_cipher(key: bytes, salt: bytes) -> AESGCM:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=_INFO).derive(key)
    return AESGCM(derived)


def _frame_params(header: bytes, index: int, size: int) -> tuple[bytes, bytes]:
    counter = struct.pack(">I", index)
    return b"\0" * 8 + counter, header + counter + struct.pack(">I", size)


def _read_exact(source, size: int) -> bytes:
    if size == 0:
        return b""
    first = source.read(size)
    if not first:
        raise DecryptionError("Invalid encrypted file")
    if len(first) == size:
        return first
    parts = bytearray(first)
    while len(parts) < size:
        part = source.read(size - len(parts))
        if not part:
            raise DecryptionError("Invalid encrypted file")
        parts.extend(part)
    return bytes(parts)


def _encrypt_stream(source, output, key: bytes, salt: bytes) -> None:
    cipher = _file_cipher(key, salt)
    header = _MAGIC + salt
    output.write(header)
    index = 0
    while True:
        data = source.read(_CHUNK)
        if data and index >= _MAX_CHUNKS:
            raise ValueError("file exceeds the 64 GiB limit")
        nonce, aad = _frame_params(header, index, len(data))
        output.write(struct.pack(">I", len(data)))
        output.write(cipher.encrypt(nonce, data, aad))
        if not data:
            return
        index += 1


def _decrypt_stream(source, output, key: bytes) -> None:
    header = _read_exact(source, 36)
    if not header.startswith(_MAGIC):
        raise DecryptionError("Invalid encrypted file")
    cipher = _file_cipher(key, header[4:])
    index = 0
    while True:
        size = struct.unpack(">I", _read_exact(source, 4))[0]
        if size > _CHUNK or (size and index >= _MAX_CHUNKS):
            raise DecryptionError("Invalid encrypted file")
        ciphertext = _read_exact(source, size + 16)
        nonce, aad = _frame_params(header, index, size)
        try:
            data = cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise DecryptionError("Invalid encrypted file") from exc
        if size == 0:
            if source.read(1):
                raise DecryptionError("Invalid encrypted file")
            return
        output.write(data)
        index += 1


def _transform_file(source, destination, key: bytes, decrypting: bool) -> None:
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
                    _decrypt_stream(src, output, key)
                else:
                    _encrypt_stream(src, output, key, os.urandom(32))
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
