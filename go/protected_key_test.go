package kivoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestProtectedKeyVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/protected_key_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ File, Password, Key string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnprotectKey([]byte(v.File), v.Password)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal(err)
	}
	if _, err := UnprotectKey([]byte(v.File), "wrong password"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestProtectKey(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	file, err := ProtectKey(key, "a long test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnprotectKey(file, "a long test passphrase")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	if _, err := ProtectKey(key, "short"); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
