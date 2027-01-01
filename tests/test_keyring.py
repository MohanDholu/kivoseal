import json
from pathlib import Path
import unittest

from kivoseal import DecryptionError, Keyring, generate_key


class KeyringTests(unittest.TestCase):
    def test_vector(self):
        v = json.loads(Path(__file__).with_name("keyring_vectors.json").read_text())
        ring = Keyring({v["id"]: bytes.fromhex(v["key"])}, v["id"])
        self.assertEqual(ring.decrypt(v["token"], bytes.fromhex(v["aad"])), bytes.fromhex(v["data"]))

    def test_rotation_and_binding(self):
        old, new = generate_key(), generate_key()
        first = Keyring({"old": old}, "old")
        ring = Keyring({"old": old, "new": new, "alias": old}, "new")
        token = first.encrypt(b"hello", b"record:1")
        self.assertEqual(ring.decrypt(token, b"record:1"), b"hello")
        rotated = ring.rotate(token, b"record:1")
        self.assertTrue(rotated.startswith("KSK1.new."))
        self.assertEqual(Keyring({"new": new}, "new").decrypt(rotated, b"record:1"), b"hello")
        for bad in (token.replace(".old.", ".alias."), token.replace(".old.", ".missing."), "garbage"):
            with self.assertRaises(DecryptionError):
                ring.decrypt(bad, b"record:1")
        with self.assertRaises(DecryptionError):
            ring.decrypt(token, b"record:2")
        with self.assertRaises(ValueError):
            Keyring({"bad.id": old}, "bad.id")
        with self.assertRaises(ValueError):
            Keyring({"old": b"short"}, "old")
        with self.assertRaises(ValueError):
            ring.encrypt(b"", b"x" * 65536)
