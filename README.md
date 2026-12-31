# KivoSeal

A small Python library for authenticated encryption with AES-256-GCM, implemented by the cryptography package.

## Install

From this directory, create a virtual environment and install:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Use

```python
from kivoseal import generate_key, encrypt_text, decrypt_text

key = generate_key()
token = encrypt_text("Hello", key)
print(token)
print(decrypt_text(token, key))
```

For binary data use `encrypt(data_bytes, key)` and `decrypt(token, key)`. A malformed or unauthenticated token raises `DecryptionError`.

## Check

```sh
python -m unittest discover -s tests -v
```

Tests cover round trips, different ciphertexts for repeated messages, wrong keys, tampering, malformed tokens and invalid keys.

## Security and release

The token contains a version marker, random 12-byte nonce and authenticated ciphertext. The version marker is authenticated as associated data. Tokens are encoded with URL-safe base64, which provides no secrecy by itself.

Keep the 32-byte key secret in a managed key store. Retain it securely if you need to decrypt later. Never publish keys or log them. Losing the key prevents recovery. Random nonces are appropriate for bounded usage. High-volume deployments need a nonce and key-rotation strategy with usage limits. This example handles data in memory and does not implement streaming or key exchange.

This library has not received an independent security audit. See [SECURITY.md](SECURITY.md) for deployment guidance and the scope of the review.

## Password protection

```python
from kivoseal import encrypt_with_password, decrypt_with_password

token = encrypt_with_password(b"Hello", "replace with a long unique passphrase")
data = decrypt_with_password(token, "replace with a long unique passphrase")
```

Password tokens use scrypt (N=131072, r=8, p=1) with a fresh 16-byte salt and AES-256-GCM with a fresh 12-byte nonce. Each derivation uses roughly 128 MiB of memory. Benchmark on deployment hardware and limit concurrent attempts. Stolen tokens allow offline password guessing. Use a long unique passphrase or use randomly generated keys where possible.

## Deployment hardening

- Keep keys in a platform keystore or managed KMS. Restrict access and plan key rotation and recovery.
- Use TLS for transport. Avoid logging plaintext, passwords, keys and tokens.
- Authenticate and authorize callers. Rate-limit decryption endpoints and bound input sizes and concurrency.
- Separate keys by environment and purpose. Back up keys securely if recovery is required.
- Test key rotation, corrupted inputs and failure handling. Review dependencies and arrange an independent audit before production release.
- Encryption cannot protect data from an attacker controlling the process while it has access to keys or plaintext.

## Python and Go releases

The Go implementation is in `go/` and supports the same key and password token
formats. Tests include interoperability vectors in both directions. See
[RELEASE.md](RELEASE.md) for publishing instructions.

## Version 0.3 limits

Messages are limited to 16 MiB and passwords to 1024 UTF-8 bytes. Decryption requires canonical URL-safe Base64. See [CHANGELOG.md](CHANGELOG.md) for compatibility details.
