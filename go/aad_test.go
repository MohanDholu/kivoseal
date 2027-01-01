package kivoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestAADVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/aad_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Key, AAD, Data, Token string }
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
	got, err := DecryptWithAAD(v.Token, key, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("vector: %v", err)
	}
}

func TestAADContextAndRotation(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, aad := range [][]byte{nil, []byte("user:42"), make([]byte, MaxAADBytes)} {
		token, err := EncryptWithAAD([]byte("hello"), key, aad)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecryptWithAAD(token, key, aad)
		if err != nil || string(got) != "hello" {
			t.Fatalf("round trip: %v", err)
		}
		if _, err := DecryptWithAAD(token, key, []byte("wrong")); err == nil {
			t.Fatal("wrong context accepted")
		}
		if _, err := Decrypt(token, key); err == nil {
			t.Fatal("legacy accepted new token")
		}
		rotated, err := RotateKeyWithAAD(token, key, newKey, aad)
		if err != nil {
			t.Fatal(err)
		}
		got, err = DecryptWithAAD(rotated, newKey, aad)
		if err != nil || string(got) != "hello" {
			t.Fatalf("rotation: %v", err)
		}
		if _, err := RotateKeyWithAAD(token, key, key, aad); err != ErrSameKey {
			t.Fatal("same key accepted")
		}
	}
	if _, err := EncryptWithAAD(nil, key, make([]byte, MaxAADBytes+1)); err != ErrAADTooLarge {
		t.Fatal("oversize accepted")
	}
	legacy, err := Encrypt(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptWithAAD(legacy, key, nil); err == nil {
		t.Fatal("legacy accepted")
	}
}
