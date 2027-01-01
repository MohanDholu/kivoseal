package kivoseal

import (
	"bytes"
	"errors"
	"unicode/utf8"
)

var ErrInvalidProtectedKey = errors.New("invalid protected key or passphrase")
var ErrShortPassphrase = errors.New("passphrase must contain 12-1024 UTF-8 bytes")

// ProtectKey wraps a 32-byte key using a passphrase in the KVP1 format.
func ProtectKey(key []byte, password string) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	if !utf8.ValidString(password) || len(password) < 12 || len(password) > MaxPasswordBytes {
		return nil, ErrShortPassphrase
	}
	plain := append([]byte("KVP1"), key...)
	defer clear(plain)
	token, err := EncryptWithPassword(plain, password)
	if err != nil {
		return nil, err
	}
	return []byte("KVP1\n" + token), nil
}

// UnprotectKey recovers a key from a KVP1 protected key file.
func UnprotectKey(data []byte, password string) ([]byte, error) {
	if len(data) != 117 || !bytes.HasPrefix(data, []byte("KVP1\n")) {
		return nil, ErrInvalidProtectedKey
	}
	plain, err := DecryptWithPassword(string(data[5:]), password)
	if err != nil {
		return nil, ErrInvalidProtectedKey
	}
	defer clear(plain)
	if len(plain) != 36 || !bytes.HasPrefix(plain, []byte("KVP1")) {
		return nil, ErrInvalidProtectedKey
	}
	return append([]byte(nil), plain[4:]...), nil
}
