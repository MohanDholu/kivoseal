# KivoSeal v1.0.0

The first stable API release for Python and Go. Existing SBX1, SBP1 and KSF1
formats remain compatible with 0.5.0 within the documented limits.

## Install

```sh
pip install kivoseal==1.0.0
go get github.com/MohanDholu/kivoseal/go@v1.0.0
```

## Requirements

- Python 3.10 or newer with cryptography 51.0.1 or newer.
- Go 1.26 or newer. Use a current security patch release.

## Security work

- Updated cryptographic dependencies.
- Improved key cleanup and early input validation.
- Added parser mutation tests, fuzz targets and dependency checks.
- Documented the internal review in [SECURITY-REVIEW-1.0.0.md](SECURITY-REVIEW-1.0.0.md).

The review was internal. An independent cryptographic audit has not been
performed. See [SECURITY.md](SECURITY.md) and [FILE-FORMAT.md](FILE-FORMAT.md)
for operational limits and remaining risks.
