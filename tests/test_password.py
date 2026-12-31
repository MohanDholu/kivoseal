import base64
import unittest

from kivoseal import DecryptionError, decrypt_with_password, encrypt_with_password


class PasswordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "a long unique example passphrase"
        cls.token = encrypt_with_password(b"secret", cls.password)

    def test_roundtrip(self):
        self.assertEqual(decrypt_with_password(self.token, self.password), b"secret")

    def test_wrong_password(self):
        with self.assertRaises(DecryptionError):
            decrypt_with_password(self.token, "wrong password")

    def test_tampering(self):
        raw = bytearray(base64.urlsafe_b64decode(self.token))
        raw[-1] ^= 1
        with self.assertRaises(DecryptionError):
            decrypt_with_password(base64.urlsafe_b64encode(raw).decode(), self.password)

    def test_randomized(self):
        self.assertNotEqual(self.token, encrypt_with_password(b"secret", self.password))

    def test_malformed(self):
        with self.assertRaises(DecryptionError):
            decrypt_with_password("!!!", self.password)

    def test_empty_password(self):
        with self.assertRaises(ValueError):
            encrypt_with_password(b"secret", "")
