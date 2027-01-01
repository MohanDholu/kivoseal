package kivoseal

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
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
	raw, err := os.ReadFile("testdata/vectors.json")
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

func TestSecurityLimits(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	oversize := make([]byte, MaxPlaintextBytes+1)
	if _, err := Encrypt(oversize, key); err != ErrDataTooLarge {
		t.Fatalf("oversize encryption: %v", err)
	}
	if _, err := EncryptWithPassword(oversize, "passphrase"); err != ErrDataTooLarge {
		t.Fatalf("oversize password encryption: %v", err)
	}
	if _, err := EncryptWithPassword([]byte("x"), strings.Repeat("é", MaxPasswordBytes/2+1)); err != ErrInvalidPassword {
		t.Fatalf("oversize password: %v", err)
	}
	if _, err := DecryptWithPassword(strings.Repeat("A", maxTokenChars+1), "passphrase"); err != ErrInvalidToken {
		t.Fatalf("oversize token: %v", err)
	}
}

func TestCanonicalEncoding(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := Encrypt(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	index := strings.IndexByte(alphabet, token[len(token)-2])
	alternate := token[:len(token)-2] + string(alphabet[index^1]) + "="
	for _, invalid := range []string{alternate, token + "\n", strings.TrimRight(token, "=")} {
		if _, err := Decrypt(invalid, key); err == nil {
			t.Fatal("noncanonical token accepted")
		}
	}
}

func TestRotateKey(t *testing.T) {
	oldKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{nil, []byte("hello")} {
		token, err := Encrypt(data, oldKey)
		if err != nil {
			t.Fatal(err)
		}
		rotated, err := RotateKey(token, oldKey, newKey)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := Decrypt(rotated, newKey)
		if err != nil || string(plain) != string(data) {
			t.Fatalf("rotated: %v", err)
		}
		if _, err := Decrypt(rotated, oldKey); err == nil {
			t.Fatal("old key accepted")
		}
		again, err := RotateKey(token, oldKey, newKey)
		if err != nil || again == rotated {
			t.Fatalf("fresh nonce: %v", err)
		}
		if _, err := RotateKey(token, oldKey, oldKey); err != ErrSameKey {
			t.Fatal("same key accepted")
		}
		if _, err := RotateKey(token, oldKey, []byte("short")); err != ErrInvalidKey {
			t.Fatal("short key accepted")
		}
		raw, _ := base64.URLEncoding.DecodeString(token)
		raw[len(raw)-1] ^= 1
		if _, err := RotateKey(base64.URLEncoding.EncodeToString(raw), oldKey, newKey); err != ErrInvalidToken {
			t.Fatal("tampered token accepted")
		}
	}
}

func TestRotatePythonToken(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		KeyHex    string `json:"key_hex"`
		Token     string `json:"python_key_token"`
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	oldKey, err := hex.DecodeString(v.KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := RotateKey(v.Token, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Decrypt(rotated, newKey)
	if err != nil || string(data) != v.Plaintext {
		t.Fatalf("rotated vector: %v", err)
	}
}
