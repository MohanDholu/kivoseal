import hashlib
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from kivoseal import DecryptionError
from kivoseal.kms import AWSKMSWrapper, AzureKeyVaultWrapper, GoogleKMSWrapper


class FakeAWS:
    def encrypt(self, **kw):
        self.kw = kw
        return {"CiphertextBlob": b"sealed"}

    def decrypt(self, **kw):
        self.dec = kw
        return {"Plaintext": self.kw["Plaintext"]}


class KMSWrapperTests(unittest.TestCase):
    def test_aws_context(self):
        client = FakeAWS()
        wrapper = AWSKMSWrapper(client, "arn:key")
        key = bytes(range(32))
        wrapped = wrapper.wrap_key(key, b"context")
        self.assertEqual(wrapper.unwrap_key(wrapped, b"context"), key)
        self.assertEqual(client.kw["EncryptionContext"], client.dec["EncryptionContext"])
        self.assertEqual(client.kw["EncryptionContext"]["KivoSealContextSHA256"],
                         hashlib.sha256(b"context").hexdigest())
        wrapper.unwrap_key(wrapped, b"other")
        self.assertNotEqual(client.kw["EncryptionContext"], client.dec["EncryptionContext"])

    def test_azure_context(self):
        class Client:
            def encrypt(self, alg, data):
                self.block = data
                return SimpleNamespace(ciphertext=b"sealed")

            def decrypt(self, alg, data):
                return SimpleNamespace(plaintext=self.block)
        module = SimpleNamespace(EncryptionAlgorithm=SimpleNamespace(rsa_oaep_256="RSA-OAEP-256"))
        with patch.dict(sys.modules, {"azure.keyvault.keys.crypto": module}):
            wrapper = AzureKeyVaultWrapper(Client())
            key = bytes(32)
            wrapped = wrapper.wrap_key(key, b"context")
            self.assertEqual(wrapper.unwrap_key(wrapped, b"context"), key)
            with self.assertRaises(DecryptionError):
                wrapper.unwrap_key(wrapped, b"other")

    def test_google_checksums(self):
        # A deterministic stand-in checks that integrity fields are verified.
        crc = SimpleNamespace(value=lambda data: sum(data))
        class Client:
            def encrypt(self, request):
                self.request = request
                return SimpleNamespace(verified_plaintext_crc32c=True,
                    verified_additional_authenticated_data_crc32c=True,
                    ciphertext=b"sealed", ciphertext_crc32c=sum(b"sealed"))

            def decrypt(self, request):
                self.dec = request
                return SimpleNamespace(plaintext=bytes(32), plaintext_crc32c=self.check)
            check = 0
        with patch.dict(sys.modules, {"google_crc32c": crc}):
            client = Client()
            wrapper = GoogleKMSWrapper(client, "projects/p/locations/l/keyRings/r/cryptoKeys/k")
            wrapped = wrapper.wrap_key(bytes(32), b"context")
            self.assertEqual(wrapper.unwrap_key(wrapped, b"context"), bytes(32))
            client.check = 1
            with self.assertRaises(ValueError):
                wrapper.unwrap_key(wrapped, b"context")
