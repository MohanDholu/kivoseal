# KivoSeal v1.6.0

Optional Python and Go adapters support AWS KMS, Google Cloud KMS and Azure
Key Vault for envelope encryption. Go cloud dependencies live in a separate
module. Tests cover simulated provider responses and integrity failures.

Install Python with `pip install 'kivoseal[aws,google,azure]==1.6.0'`.
Install Go with `go get github.com/MohanDholu/kivoseal/go@v1.6.0` and
`go get github.com/MohanDholu/kivoseal/go/kms@v1.6.0`.

Live cloud operations require your own credentials and configured keys.
See README.md for provider configuration and limitations.
