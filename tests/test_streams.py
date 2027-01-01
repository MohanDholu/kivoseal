import io
import unittest

from kivoseal import (DecryptionError, decrypt_stream, decrypt_stream_with_aad,
                      encrypt_stream, encrypt_stream_with_aad)


class ShortReader:
    def __init__(self, data):
        self.stream = io.BytesIO(data)

    def read(self, size):
        return self.stream.read(min(size, 8192))


class ShortWriter:
    def __init__(self):
        self.stream = io.BytesIO()

    def write(self, data):
        return self.stream.write(data[:4096])


class StreamTests(unittest.TestCase):
    def test_short_io(self):
        data, key = b"hello" * 300000, bytes(range(32))
        for bound in (False, True):
            enc, dec = ShortWriter(), ShortWriter()
            if bound:
                encrypt_stream_with_aad(ShortReader(data), enc, key, b"id")
                decrypt_stream_with_aad(ShortReader(enc.stream.getvalue()), dec, key, b"id")
            else:
                encrypt_stream(ShortReader(data), enc, key)
                decrypt_stream(ShortReader(enc.stream.getvalue()), dec, key)
            self.assertEqual(dec.stream.getvalue(), data)

    def test_discard_on_truncation(self):
        enc = io.BytesIO()
        encrypt_stream(io.BytesIO(b"hello"), enc, bytes(32))
        with self.assertRaises(DecryptionError):
            decrypt_stream(io.BytesIO(enc.getvalue()[:-1]), io.BytesIO(), bytes(32))
