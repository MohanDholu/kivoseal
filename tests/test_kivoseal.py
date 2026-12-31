import base64
import unittest

from kivoseal import (
    DecryptionError, decrypt, decrypt_text, encrypt, encrypt_text, generate_key,
)


class KivoSealTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()

    def test_text_roundtrip(self):
        for message in ["", "Hello, world!", "नमस्ते 🌍"]:
            self.assertEqual(decrypt_text(encrypt_text(message, self.key), self.key), message)

    def test_binary_roundtrip(self):
        data = bytes(range(256))
        self.assertEqual(decrypt(encrypt(data, self.key), self.key), data)

    def test_randomized(self):
        self.assertNotEqual(encrypt(b"same", self.key), encrypt(b"same", self.key))

    def test_wrong_key(self):
        with self.assertRaises(DecryptionError):
            decrypt(encrypt(b"secret", self.key), generate_key())

    def test_tampering(self):
        raw = bytearray(base64.urlsafe_b64decode(encrypt(b"secret", self.key)))
        raw[-1] ^= 1
        with self.assertRaises(DecryptionError):
            decrypt(base64.urlsafe_b64encode(raw).decode(), self.key)

    def test_malformed(self):
        for token in ["", "!!!", "é", "U0JYMQ=="]:
            with self.assertRaises(DecryptionError):
                decrypt(token, self.key)

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            encrypt(b"test", b"short")


if __name__ == "__main__":
    unittest.main()
