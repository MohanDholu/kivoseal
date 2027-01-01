# Security notes

## Review scope for 0.3.0

The Python and Go implementations were reviewed for input handling, token
parsing, resource use and interoperability. This was a focused code review.
An independent cryptographic audit has not been performed.

The parsers now enforce a 16 MiB message limit and canonical URL-safe Base64.
Password derivation accepts at most 1024 UTF-8 bytes. Both implementations
retain the existing token formats and use the underlying libraries for AES-GCM
and scrypt.

## Deployment

- Store random keys in a managed key store and plan rotation and recovery.
- Never log keys, passwords or plaintext.
- Limit concurrent password operations. Each scrypt derivation uses roughly
  128 MiB of memory. An application exposing decryption over a network must
  authenticate callers and rate-limit requests.
- Random GCM nonces have a finite safe usage budget. Set per-key usage limits
  and rotate keys before reaching them.
- Review dependency advisories and arrange an independent review before using
  this library for production secrets.

For a security report, use the repository's private vulnerability reporting
feature if enabled. Avoid posting secrets or exploit details in a public issue.

## Key rotation

Rotation decrypts data in memory and encrypts it under the new key with a fresh
nonce. Protect both keys during migration. Keep the old key available until
all records and required backups have been migrated or retired. Use atomic
writes to prevent a token from being paired with the wrong key identifier.

The Go helper clears its plaintext buffer after use on a best effort basis.
Python bytes cannot be reliably wiped. Rotation cannot undo past exposure.
