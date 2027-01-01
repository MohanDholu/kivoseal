# KivoSeal v0.5.0

Adds streaming file encryption and decryption for Python and Go. Both
implementations read and write the KSF1 format.

## Python

```sh
pip install kivoseal==0.5.0
```

Use `encrypt_file(source, destination, key)` and
`decrypt_file(source, destination, key)`.

## Go

```sh
go get github.com/MohanDholu/kivoseal/go@v0.5.0
```

Use `EncryptFile(source, destination, key)` and
`DecryptFile(source, destination, key)`. Both return an error.

## File handling

Files up to 64 GiB are processed in chunks. The output path must not exist.
Decryption publishes the output only after the complete file authenticates.
The destination filesystem must support hard links. See
[FILE-FORMAT.md](FILE-FORMAT.md) for limits, format details and temporary file
handling.

Existing text and binary token APIs remain available. File keys must be stored
securely by the application. The file format has not received an independent
cryptographic audit.
