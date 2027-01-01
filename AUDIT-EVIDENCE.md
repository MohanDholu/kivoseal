# Internal review evidence for the 2.0.0 milestone

This is preparatory evidence. An independent cryptographic audit has not been
performed. The released baseline is v1.6.0. The review branch contains a
proposed hardening change and has not been released.

## Finding and candidate mitigation

KSE1 decryption and rewrapping previously called the key wrapper before
validating the embedded SBX2 payload. A malformed payload could therefore
cause a cloud KMS request. The candidate validates the payload's encoding,
marker and size before calling the wrapper in Python and Go. Regression tests
verify that malformed payloads do not invoke the wrapper.

A structurally valid but unauthenticated envelope can still cause a KMS
request. Applications must authenticate and rate-limit callers and monitor
provider costs. This change has not been independently reviewed.

## Checks on the candidate

- Python unit tests passed, including the new wrapper-call regression test.
- Go race tests and vet passed for the core and optional KMS modules.
- govulncheck with tests reported no known vulnerabilities for both modules.
- pip-audit reported no known vulnerabilities for the tested Python runtime.
- Go file and token parser fuzz targets each ran for approximately three
  seconds with two workers and passed.

These checks used macOS arm64, Python 3.11 and Go 1.26.12. Scanner results
depend on the advisory database at the time of execution. Cloud KMS tests
use simulated clients. Live provider behavior and permissions remain untested.

## Reproduction

From a clean checkout with the documented Python and Go requirements installed:

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
(cd go && go test -race ./... && go vet ./... && govulncheck -test ./...)
(cd go/kms && go test -race ./... && go vet ./... && govulncheck -test ./...)
(cd go && go test -run '^$' -fuzz '^FuzzDecryptFile$' -fuzztime=3s -parallel=2)
(cd go && go test -run '^$' -fuzz '^FuzzDecryptToken$' -fuzztime=3s -parallel=2)
```

Run pip-audit in a clean environment against the resolved runtime
dependencies. See AUDIT-SCOPE.md for the threat model and review scope.
