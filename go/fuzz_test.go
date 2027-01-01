package kivoseal

import (
	"bytes"
	"io"
	"testing"
)

func FuzzDecryptFile(f *testing.F) {
	key := make([]byte, 32)
	salt := make([]byte, 32)
	var valid bytes.Buffer
	if err := encryptStream(bytes.NewReader([]byte("test")), &valid, key, salt); err != nil {
		f.Fatal(err)
	}
	f.Add(valid.Bytes())
	f.Add([]byte{})
	f.Add([]byte("KSF1"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 2*fileChunkSize {
			t.Skip()
		}
		_ = decryptStream(bytes.NewReader(input), io.Discard, key)
	})
}

func FuzzDecryptToken(f *testing.F) {
	key := make([]byte, 32)
	token, err := Encrypt([]byte("test"), key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = Decrypt(input, key)
	})
}
