import json
from pathlib import Path
import unittest

from kivoseal import decrypt, decrypt_with_password


class InteropTests(unittest.TestCase):
    def test_go_vectors(self):
        v = json.loads(Path(__file__).with_name("vectors.json").read_text())
        expected = v["plaintext"].encode()
        self.assertEqual(decrypt(v["go_key_token"], bytes.fromhex(v["key_hex"])), expected)
        self.assertEqual(decrypt_with_password(v["go_password_token"], v["password"]), expected)
