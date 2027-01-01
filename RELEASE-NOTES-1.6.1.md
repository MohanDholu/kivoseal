# KivoSeal v1.6.1

Python and Go reject malformed envelope payloads before invoking a key wrapper.
Regression tests verify malformed payloads skip unwrap requests.

Install Python with `pip install kivoseal==1.6.1` or Go with
`go get github.com/MohanDholu/kivoseal/go@v1.6.1`.

The KSE1 and SBX2 formats remain unchanged. Valid-looking unauthenticated
requests can still reach KMS, so applications should rate-limit access.
The independent audit remains outstanding.
