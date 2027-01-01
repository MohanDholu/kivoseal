import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

from kivoseal import DecryptionError, protect_key, unprotect_key
from kivoseal.cli import main


class ProtectedKeyTests(unittest.TestCase):
    def test_vector_and_wrong_password(self):
        v = json.loads(Path(__file__).with_name("protected_key_vectors.json").read_text())
        data = v["file"].encode("ascii")
        self.assertEqual(unprotect_key(data, v["password"]), bytes.fromhex(v["key"]))
        with self.assertRaises(DecryptionError):
            unprotect_key(data, "wrong password")

    def test_protected_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, src, enc, out = (root / n for n in ("key", "src", "enc", "out"))
            src.write_bytes(b"hello")
            with patch("kivoseal.cli._prompt", return_value="a long test passphrase"):
                self.assertEqual(main(["keygen", "--passphrase", str(key)]), 0)
                self.assertTrue(key.read_bytes().startswith(b"KVP1\n"))
                self.assertEqual(main(["encrypt", "--key-file", str(key), str(src), str(enc)]), 0)
                self.assertEqual(main(["decrypt", "--key-file", str(key), str(enc), str(out)]), 0)
            self.assertEqual(out.read_bytes(), b"hello")

    def test_permissions_and_limits(self):
        with self.assertRaises(ValueError):
            protect_key(bytes(32), "short")
        with self.assertRaises(DecryptionError):
            unprotect_key(b"KVP1\ninvalid", "a long test passphrase")
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as tmp:
                key = Path(tmp) / "key"
                key.write_bytes(bytes(32))
                key.chmod(0o644)
                self.assertEqual(main(["encrypt", "--key-file", str(key), "unused", "unused2"]), 1)
