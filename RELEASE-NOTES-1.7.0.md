# KivoSeal v1.7.0

Python and Go CLIs can create passphrase-protected KVP1 key files with
`kivoseal keygen --passphrase KEYFILE`. Encryption and decryption prompt for
the passphrase when needed. Unix key files with group or other permissions
are now rejected.

Install Python with `pip install kivoseal==1.7.0` or Go with
`go get github.com/MohanDholu/kivoseal/go@v1.7.0`.

Raw 32-byte key files remain supported. See README.md for key handling and
Windows ACL guidance. Existing encrypted data formats are unchanged.
