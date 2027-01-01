import base64
import json
from pathlib import Path
import unittest

from kivoseal import (MAX_AAD_BYTES, DecryptionError, decrypt, decrypt_with_aad,
                      encrypt, encrypt_with_aad, generate_key, rotate_key_with_aad)


class AADTests(unittest.TestCase):
    def test_vector(self):
        v = json.loads(Path(__file__).with_name("aad_vectors.json").read_text())
        self.assertEqual(decrypt_with_aad(v["token"], bytes.fromhex(v["key"]),
                                         bytes.fromhex(v["aad"])), bytes.fromhex(v["data"]))

    def test_context_and_rotation(self):
        key, new_key = generate_key(), generate_key()
        for aad in (b"", b"user:42", b"x" * MAX_AAD_BYTES):
            token = encrypt_with_aad(b"hello", key, aad)
            self.assertEqual(decrypt_with_aad(token, key, aad), b"hello")
            with self.assertRaises(DecryptionError):
                decrypt_with_aad(token, key, aad + b"x" if len(aad) < MAX_AAD_BYTES else b"other")
            with self.assertRaises(DecryptionError):
                decrypt(token, key)
            rotated = rotate_key_with_aad(token, key, new_key, aad)
            self.assertEqual(decrypt_with_aad(rotated, new_key, aad), b"hello")
            with self.assertRaises(DecryptionError):
                decrypt_with_aad(rotated, key, aad)
            with self.assertRaises(ValueError):
                rotate_key_with_aad(token, key, key, aad)
        with self.assertRaises(ValueError):
            encrypt_with_aad(b"", key, b"x" * (MAX_AAD_BYTES + 1))
        with self.assertRaises(TypeError):
            encrypt_with_aad(b"", key, "text")
        with self.assertRaises(DecryptionError):
            decrypt_with_aad(encrypt(b"hello", key), key, b"")

    def test_tamper(self):
        key = generate_key()
        raw = bytearray(base64.urlsafe_b64decode(encrypt_with_aad(b"hello", key, b"id")))
        raw[-1] ^= 1
        with self.assertRaises(DecryptionError):
            decrypt_with_aad(base64.urlsafe_b64encode(raw).decode(), key, b"id")
