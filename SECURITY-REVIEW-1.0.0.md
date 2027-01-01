# KivoSeal 1.0.0 internal security review

## Scope

The review covered Python and Go token encryption, password derivation, key
rotation, KSF1 file framing, input limits, output handling and interoperability.
It examined source code and the tests in this repository. It included automated
dependency checks and short parser fuzz runs on macOS arm64.

This is an internal review. No independent cryptographic audit, formal proof,
penetration test or third-party certification was performed.

## Changes

- Raised the Python cryptography requirement to 51.0.1 and Go x/crypto to
  v0.62.0. Go now requires 1.26.
- Cleared Go password-derived key buffers after use on a best effort basis.
- Rejected oversized Python text before UTF-8 encoding and returned no Go key
  on random generation failure.
- Added byte mutation tests, Go fuzz targets and release checks.

## Checks performed

- Python unit tests with cryptography 51.0.1.
- Go tests with the race detector and go vet using Go 1.26.12.
- Short fuzz runs for the Go file and token parsers.
- pip-audit 2.10.1 against the installed Python runtime dependencies
  cryptography 51.0.1, cffi 2.1.1 and pycparser 3.12.
- govulncheck v1.11.0 with tests against the Go module.

The dependency scans reported no known vulnerabilities for the tested versions
and platform at review time. Database results can change. These checks do not
establish the absence of vulnerabilities in the library or its dependencies.

## Remaining risks

- KSF1 is a custom container format and has not received an independent review.
- Nonce and salt safety depends on the operating system random generator.
  Applications must manage key lifetimes and usage limits.
- Password derivation is expensive. Network services must limit concurrent
  requests and authenticate callers.
- Decryption can leave a private plaintext temporary file after a crash.
  Protect destination directories and remove abandoned files.
- Python objects and Go cipher internals cannot be guaranteed to be erased
  from memory. A compromised process can access keys and plaintext.
- File sizes and names remain visible to the filesystem. Applications must
  manage key storage, authorization, backups and recovery.

## Repeat the checks

```sh
python -m unittest discover -s tests -v
(cd go && go test -race ./... && go vet ./...)
(cd go && govulncheck -test ./...)
```

Use a clean environment to resolve and audit the Python runtime dependencies.
Review current advisories and supported toolchain patch versions before each
release. Seek an independent cryptographic review for deployments that require
an external assurance statement.
