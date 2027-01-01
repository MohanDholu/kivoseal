# Changelog

## 0.5.0

- Add streaming file encryption and decryption in Python and Go using the shared KSF1 format.
- Authenticate each frame and require an authenticated end frame.
- Prevent overwriting existing destinations and publish output only after success.
- Add cross-language format vectors, corruption tests and file handling guidance.

## 0.4.0

- Add Python `rotate_key` and Go `RotateKey` for authenticated key rotation.
- Document migration, key identifiers and retirement of old keys.
- Preserve the existing token formats.

## 0.3.1

- Add the README as the PyPI project description and improve the package summary.

## 0.3.0

### Security changes

- Limit plaintext and decrypted messages to 16 MiB in both languages.
- Reject oversized tokens before Base64 decoding and password derivation.
- Require canonical URL-safe Base64 encoding, including padding.
- Limit passwords to 1024 UTF-8 bytes before running scrypt.
- Keep Go test vectors inside the Go module so its tests work when downloaded independently.

### Compatibility

The SBX1 and SBP1 formats and cryptographic parameters are unchanged. Tokens
produced by 0.2.0 remain readable if their messages and passwords fit the new
limits. Noncanonical encodings are now rejected. Use 0.2.0 to recover data
outside these limits, then migrate it using a suitable format.

## 0.2.0

- Initial Python and Go implementations using AES-256-GCM and scrypt.
