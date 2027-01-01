package kivoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestEnvelopeVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/envelope_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ KEK, AAD, Data, Token string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	kek, err := hex.DecodeString(v.KEK)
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
	wrapper, err := NewLocalKeyWrapper(kek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptEnvelope(v.Token, wrapper, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal(err)
	}
}

func TestEnvelopeRewrap(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewLocalKeyWrapper(key)
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewLocalKeyWrapper(newKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := EncryptEnvelope([]byte("hello"), old, []byte("record:1"))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := RewrapEnvelope(token, old, next, []byte("record:1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Split(token, ".")[2] != strings.Split(rotated, ".")[2] {
		t.Fatal("payload changed")
	}
	got, err := DecryptEnvelope(rotated, next, []byte("record:1"))
	if err != nil || string(got) != "hello" {
		t.Fatal(err)
	}
	if _, err := DecryptEnvelope(rotated, old, []byte("record:1")); err == nil {
		t.Fatal("old key accepted")
	}
	if _, err := DecryptEnvelope(rotated, next, []byte("record:2")); err == nil {
		t.Fatal("wrong context accepted")
	}
}

type countingWrapper struct{ calls int }

func (w *countingWrapper) WrapKey(_, _ []byte) ([]byte, error) { panic("unexpected wrap") }
func (w *countingWrapper) UnwrapKey(_, _ []byte) ([]byte, error) {
	w.calls++
	return nil, ErrInvalidToken
}

func TestMalformedEnvelopeSkipsUnwrap(t *testing.T) {
	w := &countingWrapper{}
	for _, token := range []string{"KSE1.YQ==.garbage", "KSE1.YQ==.U0JYMg==", "KSE1.YQ==.U0JYMQ=="} {
		if _, err := DecryptEnvelope(token, w, nil); err == nil {
			t.Fatal("invalid payload accepted")
		}
		if _, err := RewrapEnvelope(token, w, w, nil); err == nil {
			t.Fatal("invalid payload accepted")
		}
	}
	if w.calls != 0 {
		t.Fatal("malformed payload reached wrapper")
	}
}
