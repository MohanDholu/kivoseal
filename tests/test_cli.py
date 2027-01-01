import os
from pathlib import Path
import stat
import tempfile
import unittest

from kivoseal.cli import main


class CLITests(unittest.TestCase):
    def test_file_roundtrip_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, source, encrypted, output = (root / x for x in ("key", "source", "encrypted", "output"))
            source.write_bytes(b"hello" * 100)
            self.assertEqual(main(["keygen", str(key)]), 0)
            self.assertEqual(key.stat().st_size, 32)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(key.stat().st_mode) & 0o077, 0)
            self.assertEqual(main(["keygen", str(key)]), 1)
            self.assertEqual(main(["encrypt", "--key-file", str(key), str(source), str(encrypted)]), 0)
            self.assertEqual(main(["decrypt", "--key-file", str(key), str(encrypted), str(output)]), 0)
            self.assertEqual(output.read_bytes(), source.read_bytes())
            self.assertEqual(main(["decrypt", "--key-file", str(key), str(encrypted), str(output)]), 1)
            key.write_bytes(b"short")
            self.assertEqual(main(["encrypt", "--key-file", str(key), str(source), str(root / "bad")]), 1)
