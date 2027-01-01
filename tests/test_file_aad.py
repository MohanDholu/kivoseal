import io
import json
from pathlib import Path
import tempfile
import unittest

from kivoseal import (DecryptionError, decrypt_file, decrypt_file_with_aad,
                      encrypt_file_with_aad)
from kivoseal.files import _decrypt_stream


class FileAADTests(unittest.TestCase):
    def test_vector(self):
        v = json.loads(Path(__file__).with_name("file_aad_vectors.json").read_text())
        output = io.BytesIO()
        _decrypt_stream(io.BytesIO(bytes.fromhex(v["ciphertext"])), output,
                        bytes.fromhex(v["key"]), bytes.fromhex(v["aad"]))
        self.assertEqual(output.getvalue(), bytes.fromhex(v["data"]))

    def test_context_and_no_partial_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, enc, out = (root / n for n in ("src", "enc", "out"))
            src.write_bytes(b"hello" * 300000)
            key = bytes(range(32))
            encrypt_file_with_aad(src, enc, key, b"record:7")
            for operation in (lambda: decrypt_file_with_aad(enc, out, key, b"wrong"),
                              lambda: decrypt_file(enc, out, key)):
                with self.assertRaises(DecryptionError):
                    operation()
                self.assertFalse(out.exists())
            decrypt_file_with_aad(enc, out, key, b"record:7")
            self.assertEqual(out.read_bytes(), src.read_bytes())
            with self.assertRaises(ValueError):
                encrypt_file_with_aad(src, root / "bad", key, bytes(65537))
