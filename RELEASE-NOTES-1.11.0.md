# KivoSeal v1.11.0

Add live Python and Go interoperability tests on Linux, Windows and macOS.
The CI matrix covers Python 3.10, 3.12 and 3.13 and is required for publishing.

Tests generate fresh tokens, protected keys, envelopes and file streams in
both languages. They also exercise the two CLIs against each other's files.

Install Python with `pip install kivoseal==1.11.0` or Go with
`go get github.com/MohanDholu/kivoseal/go@v1.11.0`.

Existing APIs and wire formats remain unchanged. See README.md for local
interoperability test instructions.
