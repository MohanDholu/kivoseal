# KSF1 file format

KivoSeal 0.5 and later encrypt files with a 32-byte master key. Python and Go produce
and read the same format. The format does not store filenames or key IDs.

## Header

The first 36 bytes contain the ASCII marker `KSF1` followed by a random
32-byte salt. HKDF-SHA256 derives a 32-byte file key from the master key
using this salt and the UTF-8 info string `KivoSeal file v1`.

## Frames

Each frame contains a 4-byte unsigned big-endian plaintext length followed by
AES-256-GCM ciphertext and its 16-byte tag. Data frames contain at most
1 MiB of plaintext. An authenticated zero-length frame terminates the file.
No bytes may follow it.

The nonce is eight zero bytes followed by the 4-byte big-endian frame index,
starting at zero. Associated data is the complete header followed by the
4-byte frame index and 4-byte plaintext length. The index, length and header
are authenticated. A file may contain at most 65,536 data frames, for a
maximum plaintext size of 64 GiB.

The random salt gives each file its own derived key. Never reuse a salt with
the same master key. The public file APIs generate a new salt for each file.

## Operational limits

Encryption and decryption use bounded memory. Output is written to a temporary
file in the destination directory, then linked to the final path after success.
The destination must not exist, and the filesystem must support hard links.
Temporary files are removed on ordinary failures. A process crash can leave
a temporary file, including plaintext during decryption. Protect the
destination directory and clean up abandoned temporary files.

File names, sizes and filesystem metadata are not encrypted. The ciphertext
length reveals the plaintext size. The APIs do not preserve file permissions
or timestamps. Keep the key separately in a managed key store.

This format has not received an independent cryptographic audit.

## KSF2 with external associated data

The AAD file APIs use the marker `KSF2` and HKDF-SHA256 info
`KivoSeal file v2`. The salt, framing, nonce and limits match KSF1.
For each frame, append a four-byte big-endian context length and the context
bytes to the KSF1-style frame AAD, using the KSF2 header. Context is limited
to 64 KiB and is never stored in the file. Decryption requires the exact
same context. Even empty context uses KSF2. The original APIs continue to
read and write KSF1.
