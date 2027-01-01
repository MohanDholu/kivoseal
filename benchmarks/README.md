# Streaming benchmarks

Run `python benchmarks/streaming.py` from an installed source checkout and
`go test -run '^$' -bench BenchmarkFileStreams -benchmem` from `go/`.
These in-memory benchmarks exclude filesystem latency. Python reports peak
traced Python memory, which excludes some native allocations. Go reports
allocated bytes per operation, which differs from peak resident memory.

In a short Apple M4 arm64 run of 16 MiB streams, buffer reuse reduced Go
allocations from about 17.1 MiB to 2.0 MiB per encryption and from 32.1 MiB to
1.0 MiB per decryption. Python's traced decryption peak fell from 5 MiB to
3 MiB. Results vary by platform and workload. Use longer runs for comparisons.
