from pathlib import Path
import tempfile
import unittest

from kivoseal import (DecryptionError, decrypt_file, decrypt_file_with_aad,
                      encrypt_file, encrypt_file_with_aad, rotate_file, rotate_file_with_aad)


class FileRotationTests(unittest.TestCase):
    def test_rotate_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, enc, rotated, out, bad = (root / n for n in ("src", "enc", "rotated", "out", "bad"))
            src.write_bytes(b"hello" * 300000)
            old, new = bytes(range(32)), bytes(range(32, 64))
            for bound in (False, True):
                if bound:
                    encrypt_file_with_aad(src, enc, old, b"record")
                    rotate_file_with_aad(enc, rotated, old, new, b"record")
                    decrypt_file_with_aad(rotated, out, new, b"record")
                    with self.assertRaises(DecryptionError):
                        rotate_file_with_aad(enc, bad, old, new, b"wrong")
                else:
                    encrypt_file(src, enc, old)
                    rotate_file(enc, rotated, old, new)
                    decrypt_file(rotated, out, new)
                    with self.assertRaises(ValueError):
                        rotate_file(enc, bad, old, old)
                self.assertEqual(out.read_bytes(), src.read_bytes())
                damaged = bytearray(enc.read_bytes())
                damaged[-1] ^= 1
                enc.write_bytes(damaged)
                with self.assertRaises(DecryptionError):
                    if bound:
                        rotate_file_with_aad(enc, bad, old, new, b"record")
                    else:
                        rotate_file(enc, bad, old, new)
                self.assertFalse(bad.exists())
                for path in (enc, rotated, out):
                    path.unlink()

    def test_cli_rotation(self):
        from kivoseal.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new, src, enc, rotated, out = (root / n for n in ("old", "new", "src", "enc", "rot", "out"))
            src.write_bytes(b"hello")
            for key in (old, new):
                self.assertEqual(main(["keygen", str(key)]), 0)
            self.assertEqual(main(["encrypt", "--key-file", str(old), str(src), str(enc)]), 0)
            self.assertEqual(main(["rotate", "--old-key-file", str(old), "--new-key-file", str(new), str(enc), str(rotated)]), 0)
            self.assertEqual(main(["decrypt", "--key-file", str(new), str(rotated), str(out)]), 0)
            self.assertEqual(out.read_bytes(), src.read_bytes())
