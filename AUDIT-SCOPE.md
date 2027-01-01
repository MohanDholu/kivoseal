# Independent cryptographic audit scope

The proposed 2.0.0 milestone requires an independent cryptographic review.
No independent audit has been completed. Version 1.6.0 is the initial review
baseline at tag `v1.6.0`, including the Go modules tagged `go/v1.6.0` and
`go/kms/v1.6.0`. Record the exact commit and any subsequent changes in the
review report.

## Scope

- Review Python and Go token formats SBX1, SBX2 and SBP1, including AES-GCM
  nonce generation, authenticated headers, input limits and scrypt parameters.
- Review KSF1 streaming framing, key derivation, nonce and counter limits,
  truncation, reordering, corruption and destination publication.
- Review KSK1 key IDs, context binding and rotation. Review KSE1 data-key
  generation, context separation, wrapping and rewrapping.
- Review AWS, Google and Azure adapter behavior, key selection, context
  handling, provider errors and integrity checks. Use isolated test keys for
  any live provider verification.
- Review Python and Go interoperability, parser fuzz coverage, dependency
  risks, key material lifetime and failure handling.

## Threat model

An attacker may supply or modify tokens and files, substitute records between
contexts, and trigger repeated decryptions. The application supplies trusted
keys, expected context and authorized KMS clients. A compromised process,
exposed key, untrusted destination directory or malicious key provider is
outside the library's protection. Applications must protect keys, enforce
access control and rate-limit expensive password operations.

## Evidence and acceptance

Provide the source commit, format specifications, test vectors, build commands,
security scan results and known limitations. Ask the reviewer to document
scope, methods, findings and severity. Track fixes and request retesting of
material findings. Publish a 2.0.0 audit claim only with the reviewer's
permission and a report that identifies the reviewed commit and limitations.
