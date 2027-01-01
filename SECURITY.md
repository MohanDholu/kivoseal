# Security notes

## Review for 1.0.0

The maintainers performed an internal review and ran dependency scans,
tests and short fuzz runs. See [SECURITY-REVIEW-1.0.0.md](SECURITY-REVIEW-1.0.0.md)
for scope and limitations. An independent cryptographic audit has not been
performed.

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

## File encryption

The KSF1 format authenticates the header, frame index and frame length, and
requires a final authenticated frame. It derives a separate file key using a
random salt. The format has not received an independent cryptographic audit.
See FILE-FORMAT.md for the format and its limits.

Decryption may write plaintext to a private temporary file before the final
frame is verified. A process crash can leave that file behind. Use a protected
destination directory and manage abandoned temporary files.
