package kivoseal

import (
	"bytes"
	"io"
	"testing"
)

// Benchmark streaming primitives in memory, excluding filesystem latency.
func BenchmarkFileStreams(b *testing.B) {
	const size = 16 << 20
	data, key, salt := make([]byte, size), make([]byte, 32), make([]byte, 32)
	var encrypted bytes.Buffer
	if err := encryptStream(bytes.NewReader(data), &encrypted, key, salt); err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		decrypt bool
	}{{"encrypt", false}, {"decrypt", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(size)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var err error
				if tc.decrypt {
					err = decryptStream(bytes.NewReader(encrypted.Bytes()), io.Discard, key)
				} else {
					err = encryptStream(bytes.NewReader(data), io.Discard, key, salt)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
