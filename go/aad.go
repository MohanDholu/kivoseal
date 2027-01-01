package kivoseal

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// MaxAADBytes is the maximum size of caller-supplied associated data.
const MaxAADBytes = 64 * 1024

// ErrAADTooLarge indicates that associated data exceeds MaxAADBytes.
var ErrAADTooLarge = errors.New("associated data exceeds the 64 KiB limit")

func aadHeader(aad []byte) ([]byte, error) {
	if len(aad) > MaxAADBytes {
		return nil, ErrAADTooLarge
	}
	header := make([]byte, 8+len(aad))
	copy(header, "SBX2")
	binary.BigEndian.PutUint32(header[4:8], uint32(len(aad)))
	copy(header[8:], aad)
	return header, nil
}

// EncryptWithAAD encrypts data and authenticates external associated data.
// The associated data is not stored in the token.
func EncryptWithAAD(data, key, aad []byte) (string, error) {
	if len(data) > MaxPlaintextBytes {
		return "", ErrDataTooLarge
	}
	header, err := aadHeader(aad)
	if err != nil {
		return "", err
	}
	gcm, err := makeGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	raw := append([]byte("SBX2"), nonce...)
	raw = gcm.Seal(raw, nonce, data, header)
	return base64.URLEncoding.EncodeToString(raw), nil
}

// decodeAADToken validates the token structure before a potentially remote unwrap.
func decodeAADToken(token string) ([]byte, error) {
	raw, err := decode(token, "SBX2")
	if err != nil {
		return nil, err
	}
	const overhead = 4 + 12 + 16
	if len(raw) < overhead || len(raw) > overhead+MaxPlaintextBytes {
		return nil, ErrInvalidToken
	}
	return raw, nil
}

// openAAD authenticates a previously validated SBX2 token.
func openAAD(raw, key, aad []byte) ([]byte, error) {
	header, err := aadHeader(aad)
	if err != nil {
		return nil, err
	}
	gcm, err := makeGCM(key)
	if err != nil {
		return nil, err
	}
	data, err := gcm.Open(nil, raw[4:4+gcm.NonceSize()], raw[4+gcm.NonceSize():], header)
	if err != nil {
		return nil, ErrInvalidToken
	}
	return data, nil
}

// DecryptWithAAD authenticates an SBX2 token with the original associated data.
func DecryptWithAAD(token string, key, aad []byte) ([]byte, error) {
	raw, err := decodeAADToken(token)
	if err != nil {
		return nil, err
	}
	return openAAD(raw, key, aad)
}

// RotateKeyWithAAD rotates an SBX2 token using the original associated data.
func RotateKeyWithAAD(token string, oldKey, newKey, aad []byte) (string, error) {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return "", ErrInvalidKey
	}
	if subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return "", ErrSameKey
	}
	data, err := DecryptWithAAD(token, oldKey, aad)
	if err != nil {
		return "", err
	}
	defer clear(data)
	return EncryptWithAAD(data, newKey, aad)
}
