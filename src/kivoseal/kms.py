"""Optional cloud KMS wrappers. Pass authenticated SDK clients to constructors."""
import hashlib
import hmac

from . import DecryptionError


def _digest(context: bytes) -> bytes:
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    return hashlib.sha256(context).digest()


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("data key must be 32 bytes")


class AWSKMSWrapper:
    """Use a symmetric AWS KMS key. Pin the key ARN for stable decryption."""

    def __init__(self, client, key_id: str):
        if not key_id:
            raise ValueError("key ID is required")
        self.client, self.key_id = client, key_id

    def _context(self, context):
        return {"KivoSealContextSHA256": _digest(context).hex()}

    def wrap_key(self, key: bytes, context: bytes) -> bytes:
        _check_key(key)
        return self.client.encrypt(KeyId=self.key_id, Plaintext=key,
                                   EncryptionContext=self._context(context),
                                   EncryptionAlgorithm="SYMMETRIC_DEFAULT")["CiphertextBlob"]

    def unwrap_key(self, wrapped: bytes, context: bytes) -> bytes:
        return self.client.decrypt(KeyId=self.key_id, CiphertextBlob=wrapped,
                                   EncryptionContext=self._context(context),
                                   EncryptionAlgorithm="SYMMETRIC_DEFAULT")["Plaintext"]


class GoogleKMSWrapper:
    """Use a Google Cloud KMS symmetric CryptoKey resource name."""

    def __init__(self, client, key_name: str):
        if not key_name:
            raise ValueError("key name is required")
        self.client, self.key_name = client, key_name

    def wrap_key(self, key: bytes, context: bytes) -> bytes:
        import google_crc32c
        _check_key(key)
        response = self.client.encrypt(request={
            "name": self.key_name, "plaintext": key, "additional_authenticated_data": context,
            "plaintext_crc32c": google_crc32c.value(key),
            "additional_authenticated_data_crc32c": google_crc32c.value(context)})
        if (not response.verified_plaintext_crc32c or
                not response.verified_additional_authenticated_data_crc32c or
                google_crc32c.value(response.ciphertext) != response.ciphertext_crc32c):
            raise ValueError("KMS integrity check failed")
        return response.ciphertext

    def unwrap_key(self, wrapped: bytes, context: bytes) -> bytes:
        import google_crc32c
        response = self.client.decrypt(request={
            "name": self.key_name, "ciphertext": wrapped, "additional_authenticated_data": context,
            "ciphertext_crc32c": google_crc32c.value(wrapped),
            "additional_authenticated_data_crc32c": google_crc32c.value(context)})
        if google_crc32c.value(response.plaintext) != response.plaintext_crc32c:
            raise ValueError("KMS integrity check failed")
        return response.plaintext


class AzureKeyVaultWrapper:
    """Use a CryptographyClient for a versioned RSA key in Azure Key Vault."""

    def __init__(self, client):
        self.client = client

    def wrap_key(self, key: bytes, context: bytes) -> bytes:
        from azure.keyvault.keys.crypto import EncryptionAlgorithm
        _check_key(key)
        # RSA-OAEP has no AAD parameter. Bind the context inside the encrypted block.
        return self.client.encrypt(EncryptionAlgorithm.rsa_oaep_256, key + _digest(context)).ciphertext

    def unwrap_key(self, wrapped: bytes, context: bytes) -> bytes:
        from azure.keyvault.keys.crypto import EncryptionAlgorithm
        block = self.client.decrypt(EncryptionAlgorithm.rsa_oaep_256, wrapped).plaintext
        if len(block) != 64 or not hmac.compare_digest(block[32:], _digest(context)):
            raise DecryptionError("Invalid encrypted token")
        return block[:32]
