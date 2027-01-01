package kivoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestKeyringVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/keyring_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ ID, Key, AAD, Data, Token string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := hex.DecodeString(v.AAD)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(v.Data)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyring(map[string][]byte{v.ID: key}, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ring.Decrypt(v.Token, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("vector: %v", err)
	}
}

func TestKeyringRotation(t *testing.T) {
	old, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewKeyring(map[string][]byte{"old": old}, "old")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyring(map[string][]byte{"old": old, "new": newKey, "alias": old}, "new")
	if err != nil {
		t.Fatal(err)
	}
	token, err := first.Encrypt([]byte("hello"), []byte("record:1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ring.Decrypt(token, []byte("record:1"))
	if err != nil || string(got) != "hello" {
		t.Fatal(err)
	}
	rotated, err := ring.Rotate(token, []byte("record:1"))
	if err != nil || !strings.HasPrefix(rotated, "KSK1.new.") {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(token, ".old.", ".alias.", 1), "garbage"} {
		if _, err := ring.Decrypt(bad, []byte("record:1")); err == nil {
			t.Fatal("invalid token accepted")
		}
	}
	if _, err := ring.Decrypt(token, []byte("record:2")); err == nil {
		t.Fatal("wrong context accepted")
	}
	if _, err := NewKeyring(map[string][]byte{"bad.id": old}, "bad.id"); err == nil {
		t.Fatal("invalid ID accepted")
	}
	if _, err := ring.Encrypt(nil, make([]byte, MaxAADBytes)); err == nil {
		t.Fatal("oversize context accepted")
	}
}
