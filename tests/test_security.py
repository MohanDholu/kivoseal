import base64
import unittest

from kivoseal import (
    MAX_PASSWORD_BYTES, MAX_PLAINTEXT_BYTES, DecryptionError, decrypt,
    decrypt_with_password, encrypt, encrypt_with_password, generate_key,
)


class SecurityTests(unittest.TestCase):
    def test_noncanonical_base64_rejected(self):
        key = generate_key()
        token = encrypt(b"", key)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        # The last character before '=' has two unused bits.
        index = alphabet.index(token[-2])
        alternate = token[:-2] + alphabet[index ^ 1] + "="
        self.assertEqual(base64.urlsafe_b64decode(token), base64.urlsafe_b64decode(alternate))
        for invalid in [alternate, token + "\n", token.rstrip("="), None]:
            with self.assertRaises(DecryptionError):
                decrypt(invalid, key)

    def test_data_limit(self):
        data = b"x" * (MAX_PLAINTEXT_BYTES + 1)
        with self.assertRaises(ValueError):
            encrypt(data, generate_key())
        with self.assertRaises(ValueError):
            encrypt_with_password(data, "passphrase")

    def test_password_limit_in_bytes(self):
        with self.assertRaises(ValueError):
            encrypt_with_password(b"x", "é" * (MAX_PASSWORD_BYTES // 2 + 1))

    def test_oversize_token_rejected_before_password_derivation(self):
        from unittest.mock import patch
        token = "A" * (((MAX_PLAINTEXT_BYTES + 50 + 2) // 3) * 4 + 1)
        with patch("kivoseal._password_key", side_effect=AssertionError("KDF called")):
            with self.assertRaises(DecryptionError):
                decrypt_with_password(token, "passphrase")
