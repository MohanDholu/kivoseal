# KivoSeal v1.4.0

Python and Go now include a command-line tool for key generation and
interoperable file encryption and decryption.

Install Python with `pip install kivoseal==1.4.0` or Go with
`go install github.com/MohanDholu/kivoseal/go/cmd/kivoseal@v1.4.0`.

Run `kivoseal keygen secret.key`, then
`kivoseal encrypt --key-file secret.key input output.ksf`.
See README.md for safe key handling.
