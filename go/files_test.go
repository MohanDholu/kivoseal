package kivoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFileVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/file_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Key       string `json:"key_hex"`
		Salt      string `json:"salt_hex"`
		Plain     string `json:"plaintext_hex"`
		Container string `json:"container_base64"`
		MultiHash string `json:"multi_sha256"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := hex.DecodeString(v.Salt)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hex.DecodeString(v.Plain)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := base64.StdEncoding.DecodeString(v.Container)
	if err != nil {
		t.Fatal(err)
	}
	var encrypted, restored bytes.Buffer
	if err := encryptStream(bytes.NewReader(plain), &encrypted, key, salt); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encrypted.Bytes(), expected) {
		t.Fatal("Python and Go file formats differ")
	}
	if err := decryptStream(bytes.NewReader(expected), &restored, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.Bytes(), plain) {
		t.Fatal("file vector mismatch")
	}
	var multi bytes.Buffer
	if err := encryptStream(bytes.NewReader(bytes.Repeat([]byte("abcd"), fileChunkSize/4+2)), &multi, key, salt); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(multi.Bytes())
	if hex.EncodeToString(digest[:]) != v.MultiHash {
		t.Fatal("multi-frame Python and Go formats differ")
	}
}

func TestFileRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source, encrypted, restored := filepath.Join(dir, "source"), filepath.Join(dir, "encrypted"), filepath.Join(dir, "restored")
	for _, data := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte("abcd"), fileChunkSize/4+20)} {
		if err := os.WriteFile(source, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := EncryptFile(source, encrypted, key); err != nil {
			t.Fatal(err)
		}
		if err := DecryptFile(encrypted, restored, key); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(restored)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("round trip: %v", err)
		}
		if err := EncryptFile(source, encrypted, key); err == nil {
			t.Fatal("overwrote destination")
		}
		if err := DecryptFile(encrypted, source, key); err == nil {
			t.Fatal("overwrote source")
		}
		if err := os.Remove(encrypted); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(restored); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFileRejectsCorruption(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source, encrypted, target := filepath.Join(dir, "source"), filepath.Join(dir, "encrypted"), filepath.Join(dir, "target")
	if err := os.WriteFile(source, bytes.Repeat([]byte("secret"), 200000), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EncryptFile(source, encrypted, key); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte{}, original...)
	corrupt[50] ^= 1
	for _, tc := range []struct{ data, key []byte }{
		{original[:len(original)-1], key},
		{append(append([]byte{}, original...), 1), key},
		{corrupt, key}, {original, other}, {original[:36], key},
	} {
		if err := os.WriteFile(encrypted, tc.data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := DecryptFile(encrypted, target, tc.key); err == nil {
			t.Fatal("invalid file accepted")
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatal("partial output published")
		}
		temps, err := filepath.Glob(filepath.Join(dir, ".kivoseal-*"))
		if err != nil || len(temps) != 0 {
			t.Fatal("temporary file left behind")
		}
	}
}
