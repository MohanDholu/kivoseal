package kivoseal

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := Encrypt([]byte("hello"), key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Decrypt(token, key)
	if err != nil || string(data) != "hello" {
		t.Fatalf("round trip: %v", err)
	}
	other, _ := GenerateKey()
	if _, err := Decrypt(token, other); err == nil {
		t.Fatal("wrong key accepted")
	}
	raw, _ := base64.URLEncoding.DecodeString(token)
	raw[len(raw)-1] ^= 1
	if _, err := Decrypt(base64.URLEncoding.EncodeToString(raw), key); err == nil {
		t.Fatal("tampering accepted")
	}
}

func TestPassword(t *testing.T) {
	token, err := EncryptWithPassword([]byte("hello"), "long test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	data, err := DecryptWithPassword(token, "long test passphrase")
	if err != nil || string(data) != "hello" {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := DecryptWithPassword(token, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestPythonVectors(t *testing.T) {
	raw, err := os.ReadFile("../tests/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		KeyHex        string `json:"key_hex"`
		Password      string `json:"password"`
		Plaintext     string `json:"plaintext"`
		KeyToken      string `json:"python_key_token"`
		PasswordToken string `json:"python_password_token"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(v.KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Decrypt(v.KeyToken, key)
	if err != nil || string(data) != v.Plaintext {
		t.Fatalf("key vector: %v", err)
	}
	data, err = DecryptWithPassword(v.PasswordToken, v.Password)
	if err != nil || string(data) != v.Plaintext {
		t.Fatalf("password vector: %v", err)
	}
}
