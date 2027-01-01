import base64
import json
from pathlib import Path
import unittest

from kivoseal import DecryptionError, decrypt, encrypt, generate_key, rotate_key


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.old_key = generate_key()
        self.new_key = generate_key()

    def test_rotation(self):
        for data in [b"", b"hello", bytes(range(256))]:
            token = encrypt(data, self.old_key)
            rotated = rotate_key(token, self.old_key, self.new_key)
            self.assertEqual(decrypt(rotated, self.new_key), data)
            with self.assertRaises(DecryptionError):
                decrypt(rotated, self.old_key)
            self.assertNotEqual(rotated, rotate_key(token, self.old_key, self.new_key))

    def test_invalid_keys_and_token(self):
        token = encrypt(b"secret", self.old_key)
        for old, new in [(self.old_key, self.old_key), (b"short", self.new_key),
                         (self.old_key, b"short")]:
            with self.assertRaises(ValueError):
                rotate_key(token, old, new)
        with self.assertRaises(DecryptionError):
            rotate_key(token, generate_key(), self.new_key)
        raw = bytearray(base64.urlsafe_b64decode(token))
        raw[-1] ^= 1
        with self.assertRaises(DecryptionError):
            rotate_key(base64.urlsafe_b64encode(raw).decode(), self.old_key, self.new_key)

    def test_existing_go_token(self):
        vectors = json.loads(Path(__file__).with_name("vectors.json").read_text())
        rotated = rotate_key(vectors["go_key_token"], bytes.fromhex(vectors["key_hex"]), self.new_key)
        self.assertEqual(decrypt(rotated, self.new_key), vectors["plaintext"].encode())
