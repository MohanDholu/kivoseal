# KivoSeal

KivoSeal is an open-source Python and Go library for encrypting and decrypting text and binary data. It uses AES-256-GCM to authenticate encrypted data and scrypt for password-based encryption. Version 1.0 provides text, binary and streaming file APIs with key rotation.

## Install

Install the Python package from PyPI.

```sh
python -m pip install kivoseal
```

Python 3.10 or newer and Go 1.26 or newer are required. Keep the Go toolchain updated with security patches. For Go, run the following inside your module.

```sh
go get github.com/MohanDholu/kivoseal/go@v1.11.0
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

Keep the 32-byte key secret in a managed key store. Retain it securely if you need to decrypt later. Never publish keys or log them. Losing the key prevents recovery. Random nonces are appropriate for bounded usage. High-volume deployments need a nonce and key-rotation strategy with usage limits. The token APIs handle data in memory. Use the file APIs below for streaming. Key exchange is not included.

The 1.0 release received an internal code review and dependency scans. It has not received an independent security audit. See [SECURITY.md](https://github.com/MohanDholu/kivoseal/blob/main/SECURITY.md) for deployment guidance and the scope of the review.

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

The Go implementation is available with `go get github.com/MohanDholu/kivoseal/go@v1.11.0` and supports the same key and password token
formats. Tests include interoperability vectors in both directions. See
[RELEASE.md](https://github.com/MohanDholu/kivoseal/blob/main/RELEASE.md) for publishing instructions.

## Input limits

KivoSeal 0.3 and later limit messages to 16 MiB and passwords to 1024 UTF-8
bytes. Decryption requires canonical URL-safe Base64. See
[CHANGELOG.md](https://github.com/MohanDholu/kivoseal/blob/main/CHANGELOG.md)
for compatibility details.

## Key rotation

For tokens created with `encrypt` or `encrypt_text`, use a new 32-byte key
to rotate an existing token.

```python
from kivoseal import generate_key, encrypt, decrypt, rotate_key

# Example keys. In an application, retrieve them from your key store.
old_key = generate_key()
new_key = generate_key()

token = encrypt(b"Hello", old_key)
rotated = rotate_key(token, old_key, new_key)
assert decrypt(rotated, new_key) == b"Hello"
```

Go provides `RotateKey(token, oldKey, newKey)`, which returns a token and an
error. Both functions authenticate the old token and generate a fresh nonce.
They reject identical keys. If rotation fails, the caller receives an error
and no replacement token. The functions do not write to storage.

Password tokens use a separate format and are not accepted by these functions.

### Migrating stored records

1. Store the new key securely and keep the old key available.
2. Rotate each token using its current key.
3. Update the token and its key identifier together using a transaction or
   conditional write.
4. Verify the migration and required backups before retiring the old key.

A compromised old key may already have exposed older copies of the data.

## Development

From a source checkout, create a virtual environment and run the tests.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

## File encryption

File operations process data in chunks and support files up to 64 GiB.
Python and Go share the KSF1 format. The destination must be a new path on a
filesystem that supports hard links.

### Python

```python
from kivoseal import generate_key, encrypt_file, decrypt_file

# For a real application, store the key securely for later decryption.
key = generate_key()
encrypt_file("input.txt", "input.ksf", key)
decrypt_file("input.ksf", "restored.txt", key)
```

### Go

```go
package main

import (
    "log"

    kivoseal "github.com/MohanDholu/kivoseal/go"
)

func main() {
    // Store the key securely in a real application.
    key, err := kivoseal.GenerateKey()
    if err != nil {
        log.Fatal(err)
    }
    if err := kivoseal.EncryptFile("input.txt", "input.ksf", key); err != nil {
        log.Fatal(err)
    }
    if err := kivoseal.DecryptFile("input.ksf", "restored.txt", key); err != nil {
        log.Fatal(err)
    }
}
```

Decryption publishes the output only after the entire file authenticates.
A crash can leave a temporary file, including plaintext during decryption.
Protect the destination directory. File names and sizes are visible, and file
permissions and timestamps are not preserved. See
[FILE-FORMAT.md](https://github.com/MohanDholu/kivoseal/blob/main/FILE-FORMAT.md)
for the format, limits and security considerations.

## Security review

The internal review and scanner results are documented in
[SECURITY-REVIEW-1.0.0.md](https://github.com/MohanDholu/kivoseal/blob/main/SECURITY-REVIEW-1.0.0.md).
An independent cryptographic audit remains outstanding.

## Associated data (1.1.0)

Bind a token to context such as a tenant and record ID. Supply the exact same
bytes when decrypting. Context is authenticated and is not stored in the token.

```python
from kivoseal import generate_key, encrypt_with_aad, decrypt_with_aad
key = generate_key()
context = b"tenant:42/record:7"
token = encrypt_with_aad(b"hello", key, context)
assert decrypt_with_aad(token, key, context) == b"hello"
```

```go
token, err := kivoseal.EncryptWithAAD([]byte("hello"), key, []byte("tenant:42/record:7"))
if err != nil { return err }
data, err := kivoseal.DecryptWithAAD(token, key, []byte("tenant:42/record:7"))
```

Use `rotate_key_with_aad` or `RotateKeyWithAAD` to rotate these tokens.
AAD is limited to 64 KiB. Use an unambiguous encoding for multiple fields and
obtain the expected context from trusted application state. SBX2 tokens require
the AAD APIs, including when context is empty. Existing SBX1, SBP1 and KSF1
formats remain unchanged. Password and file APIs do not accept external AAD.

SBX2 contains the four ASCII bytes `SBX2`, a 12-byte nonce and AES-GCM
ciphertext with its 16-byte tag, encoded as padded URL-safe Base64. The GCM
associated data is `SBX2` followed by the four-byte big-endian context length
and the context bytes.

## Keyrings (1.2.0)

A keyring selects an active key for encryption and can decrypt with older
named keys. Load keys from a secure key store and retain old keys until
migration and backup verification are complete.

```python
from kivoseal import Keyring
ring = Keyring({"old": old_key, "current": current_key}, "current")
token = ring.encrypt(b"hello", b"record:7")
plaintext = ring.decrypt(token, b"record:7")
rotated = ring.rotate(token, b"record:7")
```

```go
ring, err := kivoseal.NewKeyring(map[string][]byte{"old": oldKey, "current": currentKey}, "current")
if err != nil { return err }
token, err := ring.Encrypt([]byte("hello"), []byte("record:7"))
if err != nil { return err }
plaintext, err := ring.Decrypt(token, []byte("record:7"))
```

Key IDs are 1–64 ASCII letters, digits, underscores or hyphens. KSK1 tokens
contain the ID in cleartext and an SBX2 token. The ID is authenticated using
context consisting of `KivoSeal/keyring/v1\0` (with a final zero byte), the
one-byte ID length, the ID and the caller's context. This prefix counts toward
the 64 KiB AAD limit. Keys are copied when constructing a keyring. Keyrings
do not store or retrieve keys from external services.

## Envelope encryption (1.3.0)

Each envelope uses a fresh data key. A key wrapper protects that key with a
separate key encryption key. Rewrapping verifies the payload and changes the
wrapped key without changing the encrypted payload.

```python
from kivoseal import LocalKeyWrapper, encrypt_envelope, decrypt_envelope
wrapper = LocalKeyWrapper(kek)  # 32-byte key from a secure key store
token = encrypt_envelope(b"hello", wrapper, b"record:7")
assert decrypt_envelope(token, wrapper, b"record:7") == b"hello"
```

```go
wrapper, err := kivoseal.NewLocalKeyWrapper(kek)
if err != nil { return err }
token, err := kivoseal.EncryptEnvelope([]byte("hello"), wrapper, []byte("record:7"))
if err != nil { return err }
plaintext, err := kivoseal.DecryptEnvelope(token, wrapper, []byte("record:7"))
```

Python supports the `KeyWrapper` protocol and Go the `KeyWrapper` interface.
Custom wrappers must authenticate the exact context and return a 32-byte key
on unwrap. Protect credentials and restrict permissions when connecting a
wrapper to an external service. Wrapped keys are limited to 8192 bytes.
Use `rewrap_envelope` or `RewrapEnvelope` to migrate to a new wrapper.

KSE1 consists of the marker, canonical padded URL-safe Base64 of the wrapped
key, and an SBX2 payload, separated by periods. The wrapper and payload use
separate contexts prefixed by `KivoSeal/envelope/v1`, a zero byte, the ASCII
word `wrap` or `data`, and another zero byte. The caller's AAD follows.
The prefix counts toward the 64 KiB AAD limit. Existing formats remain usable.

## Command line (1.4.0)

Install the Python package or install the Go command with
`go install github.com/MohanDholu/kivoseal/go/cmd/kivoseal@v1.11.0`.

```sh
kivoseal keygen secret.key
kivoseal encrypt --key-file secret.key input.txt input.ksf
kivoseal decrypt --key-file secret.key input.ksf restored.txt
```

Both commands use the same raw 32-byte key files and KSF1 format.
Key generation and file operations refuse to overwrite existing destinations.
Store the key in a protected location and retain a secure backup. Anyone with
the key can decrypt the files. File names and sizes remain visible.

## Streaming performance (1.5.0)

Python and Go reuse buffers during file processing to reduce allocations.
See [benchmarks/README.md](benchmarks/README.md) for reproducible commands,
measurement limitations and sample results. KSF1 remains unchanged.

## Cloud key management (1.6.0)

Use a cloud wrapper with the envelope API. Configure credentials through the
provider's SDK and grant only the required key permissions. Keep the key
resource identifier alongside the envelope in trusted application state.
Rewrap before retiring a key.

```python
# pip install 'kivoseal[aws]'
import boto3
from kivoseal import encrypt_envelope, decrypt_envelope
from kivoseal.kms import AWSKMSWrapper

wrapper = AWSKMSWrapper(boto3.client("kms"), key_id="arn:aws:kms:REGION:ACCOUNT:key/KEY")
token = encrypt_envelope(b"hello", wrapper, b"record:7")
plaintext = decrypt_envelope(token, wrapper, b"record:7")
```

Python also provides `GoogleKMSWrapper` with a Cloud KMS client and CryptoKey
resource name, and `AzureKeyVaultWrapper` with a `CryptographyClient` for a
versioned RSA key. Install `kivoseal[google]` or `kivoseal[azure]`.

Go cloud adapters are a separate module.

```sh
go get github.com/MohanDholu/kivoseal/go/kms@v1.11.0
```

```go
// client is an AWS SDK for Go v2 KMS client.
wrapper := &kms.AWS{Context: ctx, Client: client, KeyID: keyARN}
token, err := kivoseal.EncryptEnvelope(data, wrapper, []byte("record:7"))
```

Import `github.com/MohanDholu/kivoseal/go/kms` as `kms`. The `Google` and
`Azure` wrappers accept the respective SDK clients. Pass a cancellable context
and configure an appropriate deadline. Azure requires a key name and version.

AWS uses a symmetric key and a SHA-256 digest of the context in the encryption
context. Google uses additional authenticated data and CRC32C integrity checks.
Azure uses RSA-OAEP-256 with the context digest inside the encrypted block.
Pin the key ARN or version where applicable. Context is not secret. Cloud
operations incur provider costs and require network access. Adapter tests use
simulated clients. Verify against your own cloud keys and policies before use.

## Independent audit milestone

An independent cryptographic audit remains outstanding. The proposed scope
and release criteria are in [AUDIT-SCOPE.md](AUDIT-SCOPE.md).

## Envelope request validation (1.6.1)

Malformed SBX2 payloads in KSE1 envelopes are rejected before a key wrapper
is called. Well-formed but unauthenticated payloads can still cause a cloud
request. Authenticate and rate-limit callers of decryption services.

## Protected CLI keys (1.7.0)

Create a passphrase-protected key file with either CLI.

```sh
kivoseal keygen --passphrase secret.kvp
kivoseal encrypt --key-file secret.kvp input.txt output.ksf
kivoseal decrypt --key-file secret.kvp output.ksf restored.txt
```

The CLI prompts on a secure terminal. Use a long, unique passphrase and keep
a secure backup. Losing the passphrase or key file prevents recovery.
Existing raw 32-byte key files remain supported. On Unix, key files must
have no group or other permissions, for example `chmod 600 secret.kvp`.
On Windows, protect the file with appropriate filesystem ACLs.

KVP1 files contain the ASCII marker `KVP1` and a newline followed by an SBP1
token containing the marker `KVP1` and the 32-byte key. Python provides
`protect_key` and `unprotect_key`, and Go provides `ProtectKey` and
`UnprotectKey`. New passphrases must contain 12–1024 UTF-8 bytes.

## File associated data (1.8.0)

Use the AAD file APIs to bind a file to trusted context, such as a record ID.
Supply the same bytes during decryption. Context is not stored in the file.

```python
from kivoseal import encrypt_file_with_aad, decrypt_file_with_aad
encrypt_file_with_aad("input.txt", "input.ksf", key, b"record:7")
decrypt_file_with_aad("input.ksf", "restored.txt", key, b"record:7")
```

```go
err := kivoseal.EncryptFileWithAAD("input.txt", "input.ksf", key, []byte("record:7"))
if err != nil { return err }
err = kivoseal.DecryptFileWithAAD("input.ksf", "restored.txt", key, []byte("record:7"))
```

These APIs use KSF2 and accept up to 64 KiB of context. The original file APIs
continue to use KSF1. Each API requires its own format. See
[FILE-FORMAT.md](FILE-FORMAT.md) for details.

## File key rotation (1.9.0)

Rotate a file to a new destination with a different key. Rotation authenticates
the source and writes encrypted output directly, using a fresh file salt.
The destination is published only after the source is fully authenticated.

```sh
kivoseal rotate --old-key-file old.kvp --new-key-file new.kvp input.ksf rotated.ksf
```

```python
from kivoseal import rotate_file, rotate_file_with_aad
rotate_file("input.ksf", "rotated.ksf", old_key, new_key)
rotate_file_with_aad("bound.ksf", "rotated-bound.ksf", old_key, new_key, b"record:7")
```

```go
err := kivoseal.RotateFile("input.ksf", "rotated.ksf", oldKey, newKey)
if err != nil { return err }
err = kivoseal.RotateFileWithAAD("bound.ksf", "rotated-bound.ksf", oldKey, newKey, []byte("record:7"))
```

The CLI rotates KSF1 files. Use the AAD APIs for KSF2 files. Existing paths
are never overwritten. Verify the new file and backups before retiring the
old key. Rotation cannot undo exposure of older copies.

## Streaming APIs (1.10.0)

Use binary streams to connect KivoSeal to files, network readers or cloud
storage adapters. Python streams must be blocking. Go accepts `io.Reader`
and `io.Writer`.

```python
from kivoseal import encrypt_stream_with_aad, decrypt_stream_with_aad
encrypt_stream_with_aad(source, destination, key, b"record:7")
decrypt_stream_with_aad(encrypted_source, plaintext_destination, key, b"record:7")
```

```go
err := kivoseal.EncryptStreamWithAAD(source, destination, key, []byte("record:7"))
if err != nil { return err }
err = kivoseal.DecryptStreamWithAAD(encryptedSource, plaintextDestination, key, []byte("record:7"))
```

The versions without AAD use KSF1. The AAD versions use KSF2. Stream operations
can leave partial output on error. Decryption authenticates each frame before
writing it, but the complete stream is verified only on successful return.
Stage output privately and discard it on any error. The APIs do not close or
flush caller-owned streams. Use file APIs when atomic destination publication
is required.

## Interoperability testing (1.11.0)

The GitHub Actions matrix tests Linux, Windows and macOS with Python 3.10,
3.12 and 3.13. It generates fresh ciphertext in each language and verifies
it in the other, including token, keyring, envelope, protected key, stream and
CLI formats.

Run locally from a source checkout with Python and Go installed.

```sh
python -m pip install -e .
python tests/run_interop.py
```

The publishing workflow requires the interoperability matrix to pass.
