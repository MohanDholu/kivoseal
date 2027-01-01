package kivoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestFileAADVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/file_aad_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Key, Salt, AAD, Data, Ciphertext string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	decodeHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, salt, aad, data, want := decodeHex(v.Key), decodeHex(v.Salt), decodeHex(v.AAD), decodeHex(v.Data), decodeHex(v.Ciphertext)
	var enc, out bytes.Buffer
	if err := encryptStreamBound(bytes.NewReader(data), &enc, key, salt, aad, true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc.Bytes(), want) {
		t.Fatal("cross-language ciphertext mismatch")
	}
	if err := decryptStreamBound(bytes.NewReader(want), &out, key, aad, true); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatal(err)
	}
	if err := decryptStreamBound(bytes.NewReader(want), &out, key, []byte("wrong"), true); err == nil {
		t.Fatal("wrong context accepted")
	}
	if err := decryptStream(bytes.NewReader(want), &out, key); err == nil {
		t.Fatal("legacy API accepted KSF2")
	}
}
