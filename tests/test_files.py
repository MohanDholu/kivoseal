import base64
import io
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from kivoseal import DecryptionError, decrypt_file, encrypt_file, generate_key
from kivoseal.files import _decrypt_stream, _encrypt_stream


class FileTests(unittest.TestCase):
    def test_interoperability_vector(self):
        v = json.loads(Path(__file__).with_name("file_vectors.json").read_text())
        key = bytes.fromhex(v["key_hex"])
        plain = bytes.fromhex(v["plaintext_hex"])
        expected = base64.b64decode(v["container_base64"])
        output = io.BytesIO()
        _encrypt_stream(io.BytesIO(plain), output, key, bytes.fromhex(v["salt_hex"]))
        self.assertEqual(output.getvalue(), expected)
        restored = io.BytesIO()
        _decrypt_stream(io.BytesIO(expected), restored, key)
        self.assertEqual(restored.getvalue(), plain)
        multi = io.BytesIO()
        _encrypt_stream(io.BytesIO(b"abcd" * (1024 * 1024 // 4 + 2)), multi,
                        key, bytes.fromhex(v["salt_hex"]))
        self.assertEqual(hashlib.sha256(multi.getvalue()).hexdigest(), v["multi_sha256"])

    def test_file_roundtrip_and_no_overwrite(self):
        key = generate_key()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, encrypted, restored = root/"source", root/"encrypted", root/"restored"
            for data in [b"", b"hello", bytes(range(256)) * 8193]:
                source.write_bytes(data)
                encrypt_file(source, encrypted, key)
                decrypt_file(encrypted, restored, key)
                self.assertEqual(restored.read_bytes(), data)
                with self.assertRaises(FileExistsError):
                    encrypt_file(source, encrypted, key)
                with self.assertRaises(FileExistsError):
                    decrypt_file(encrypted, source, key)
                encrypted.unlink()
                restored.unlink()

    def test_reject_corruption_without_output(self):
        key = generate_key()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, encrypted, target = root/"source", root/"encrypted", root/"target"
            source.write_bytes(b"secret" * 200000)
            encrypt_file(source, encrypted, key)
            original = encrypted.read_bytes()
            corrupted = bytearray(original)
            corrupted[50] ^= 1
            for invalid, test_key in [
                (original[:-1], key), (original + b"x", key),
                (bytes(corrupted), key), (original, generate_key()),
                (original[:36], key),
            ]:
                encrypted.write_bytes(invalid)
                with self.assertRaises(DecryptionError):
                    decrypt_file(encrypted, target, test_key)
                self.assertFalse(target.exists())
                self.assertEqual(list(root.glob(".kivoseal-*")), [])

    def test_same_path_and_invalid_key(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/"source"
            source.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                encrypt_file(source, source, generate_key())
            with self.assertRaises(ValueError):
                encrypt_file(source, source.with_name("out"), b"short")
            self.assertEqual(source.read_bytes(), b"keep")

    def test_every_byte_is_authenticated_or_validated(self):
        v = json.loads(Path(__file__).with_name("file_vectors.json").read_text())
        key = bytes.fromhex(v["key_hex"])
        container = base64.b64decode(v["container_base64"])
        for offset in range(len(container)):
            changed = bytearray(container)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(DecryptionError):
                _decrypt_stream(io.BytesIO(changed), io.BytesIO(), key)
