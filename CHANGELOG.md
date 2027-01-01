# Changelog

## 1.11.0

- Add live Python/Go interoperability tests across Linux, Windows and macOS in CI.

## 1.10.0

- Expose blocking stream encryption and decryption APIs in Python and Go for KSF1 and KSF2.

## 1.9.0

- Add streaming file key rotation and a CLI rotate command for Python and Go.

## 1.8.0

- Add KSF2 file encryption with external associated data in Python and Go.

## 1.7.0

- Add passphrase-protected key files and permission checks to Python and Go CLIs.

## 1.6.1

- Validate envelope payloads before invoking a key wrapper in Python and Go.

## 1.6.0

- Add optional AWS KMS, Google Cloud KMS and Azure Key Vault envelope wrappers for Python and Go.

## 1.5.0

- Reuse streaming buffers in Python and Go and add memory and throughput benchmarks.

## 1.4.0

- Add Python and Go command-line tools for key generation and file encryption and decryption.

## 1.3.0

- Add envelope encryption with pluggable key wrapping and verified rewrapping in Python and Go.

## 1.2.0

- Add Python and Go keyrings with named active keys and authenticated key IDs.
- Support rotation to the active key and preserve caller context.

## 1.1.0

- Add external associated data for key-based tokens in Python and Go.
- Add authenticated rotation for SBX2 tokens and interoperability tests.
- Preserve existing token and file formats.

## 1.0.0

- Declare the Python and Go APIs stable for the 1.x series.
- Update Python cryptography and Go x/crypto requirements.
- Require Go 1.26 and recommend the patched Go 1.26.12 toolchain.
- Clear Go password-derived key buffers after use and reject oversized text before encoding.
- Add parser fuzz tests, dependency scans and a documented internal security review.
- Retain SBX1, SBP1 and KSF1 formats for compatible existing data.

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
