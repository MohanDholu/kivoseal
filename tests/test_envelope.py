import json
from pathlib import Path
import unittest

from kivoseal import (DecryptionError, LocalKeyWrapper, decrypt_envelope,
                      encrypt_envelope, generate_key, rewrap_envelope)


class EnvelopeTests(unittest.TestCase):
    def test_vector(self):
        v = json.loads(Path(__file__).with_name("envelope_vectors.json").read_text())
        wrapper = LocalKeyWrapper(bytes.fromhex(v["kek"]))
        self.assertEqual(decrypt_envelope(v["token"], wrapper, bytes.fromhex(v["aad"])),
                         bytes.fromhex(v["data"]))

    def test_rewrap_and_tamper(self):
        old, new = LocalKeyWrapper(generate_key()), LocalKeyWrapper(generate_key())
        token = encrypt_envelope(b"hello", old, b"record:1")
        self.assertEqual(decrypt_envelope(token, old, b"record:1"), b"hello")
        rotated = rewrap_envelope(token, old, new, b"record:1")
        self.assertEqual(token.split(".")[2], rotated.split(".")[2])
        self.assertEqual(decrypt_envelope(rotated, new, b"record:1"), b"hello")
        for wrapper, context in ((old, b"record:1"), (new, b"record:2")):
            with self.assertRaises(DecryptionError):
                decrypt_envelope(rotated, wrapper, context)
        broken = token[:-3] + ("A" if token[-3] != "A" else "B") + token[-2:]
        with self.assertRaises(DecryptionError):
            rewrap_envelope(broken, old, new, b"record:1")
