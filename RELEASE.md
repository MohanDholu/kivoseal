# Release Python and Go

This repository contains the Python package at the root and the Go module in
`go/`. Both use the same SBX1 and SBP1 token formats. The included test vectors
contain public test-only keys and passwords.

## Before publishing

1. Check whether the PyPI distribution name `kivoseal` is available. If it is unavailable, choose a distinct distribution name. The import name can remain `kivoseal`.
2. Replace `github.com/MohanDholu/kivoseal/go` in `go/go.mod` with the actual public
   repository path plus `/go`. Update Go import paths in your examples.
3. Review the license, dependencies, security documentation and version numbers.
   Arrange an independent security review before recommending production use.
4. Add a .gitignore and never commit real keys, passwords or credentials.

## Verify

From the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . build twine
python -m unittest discover -s tests -v
(cd go && go mod tidy && go test ./...)
python -m build
python -m twine check dist/*
```

## Python publication

Register at https://test.pypi.org/ and https://pypi.org/. Test the upload first:

```sh
python -m twine upload --repository testpypi dist/*
```

Use a TestPyPI token at the prompt. For production, configure PyPI Trusted
Publishing with GitHub Actions, or use a PyPI API token for a manual upload:

```sh
python -m twine upload dist/*
```

Never commit tokens. TestPyPI and PyPI have separate accounts and package indexes.
See https://packaging.python.org/en/latest/tutorials/packaging-projects/
and https://docs.pypi.org/trusted-publishers/.

## Go publication

Push the repository to its public Git host. From the repository root, after
reviewing and committing the release:

```sh
git tag v0.2.0
git tag go/v0.2.0
git push origin v0.2.0 go/v0.2.0
```

The root tag can identify the Python release. The Go module lives in `go/`,
so its tag must have the `go/` prefix. Replace the example version if needed.
Never move a published tag. From a separate directory, check the module using
your actual repository path:

```sh
go list -m github.com/MohanDholu/kivoseal/go@v0.2.0
go get github.com/MohanDholu/kivoseal/go@v0.2.0
```

Run `go get` inside a separate Go module. Go tools can fetch the tagged module
and it can appear on pkg.go.dev after discovery.
See https://go.dev/doc/modules/publishing and https://go.dev/ref/mod.

## Go usage

```go
key, err := kivoseal.GenerateKey()
if err != nil { return err }
token, err := kivoseal.Encrypt([]byte("Hello"), key)
if err != nil { return err }
data, err := kivoseal.Decrypt(token, key)
if err != nil { return err }
_ = data
```

Import `github.com/MohanDholu/kivoseal/go` using your real module path. The snippet
belongs inside a function returning an error. Password APIs are
`EncryptWithPassword` and `DecryptWithPassword`.
