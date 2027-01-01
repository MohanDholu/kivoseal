package kivoseal

import (
	"bytes"
	"testing"
)

func TestPublicStreams(t *testing.T) {
	data := bytes.Repeat([]byte("hello"), 300000)
	key := make([]byte, 32)
	for _, bound := range []bool{false, true} {
		var enc, out bytes.Buffer
		var err error
		if bound {
			err = EncryptStreamWithAAD(bytes.NewReader(data), &enc, key, []byte("id"))
			if err == nil {
				err = DecryptStreamWithAAD(bytes.NewReader(enc.Bytes()), &out, key, []byte("id"))
			}
		} else {
			err = EncryptStream(bytes.NewReader(data), &enc, key)
			if err == nil {
				err = DecryptStream(bytes.NewReader(enc.Bytes()), &out, key)
			}
		}
		if err != nil || !bytes.Equal(data, out.Bytes()) {
			t.Fatal(err)
		}
		truncated := enc.Bytes()[:enc.Len()-1]
		if bound {
			err = DecryptStreamWithAAD(bytes.NewReader(truncated), &out, key, []byte("id"))
		} else {
			err = DecryptStream(bytes.NewReader(truncated), &out, key)
		}
		if err == nil {
			t.Fatal("truncated stream accepted")
		}
	}
}
