// Package kivoseal provides authenticated encryption, key rotation, and streaming file encryption.
package kivoseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

// MaxPlaintextBytes is the maximum message size accepted by this package.
const MaxPlaintextBytes = 16 * 1024 * 1024

// MaxPasswordBytes limits password size in UTF-8 bytes.
const MaxPasswordBytes = 1024

const maxTokenChars = ((MaxPlaintextBytes + 48 + 2) / 3) * 4

var ErrDataTooLarge = errors.New("data exceeds the 16 MiB limit")
var ErrInvalidToken = errors.New("invalid encrypted token")
var ErrSameKey = errors.New("new key must differ from old key")
var ErrInvalidKey = errors.New("key must be 32 bytes")
var ErrInvalidPassword = errors.New("password must be nonempty UTF-8 and at most 1024 bytes")

func GenerateKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func makeGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(data, key, header []byte) (string, error) {
	if len(data) > MaxPlaintextBytes {
		return "", ErrDataTooLarge
	}
	gcm, err := makeGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	raw := append(append([]byte{}, header...), nonce...)
	raw = gcm.Seal(raw, nonce, data, header)
	return base64.URLEncoding.EncodeToString(raw), nil
}

func open(raw, key []byte, headerSize int) ([]byte, error) {
	gcm, err := makeGCM(key)
	if err != nil {
		return nil, err
	}
	minSize := headerSize + gcm.NonceSize() + gcm.Overhead()
	if len(raw) < minSize || len(raw) > minSize+MaxPlaintextBytes {
		return nil, ErrInvalidToken
	}
	nonce := raw[headerSize : headerSize+gcm.NonceSize()]
	data, err := gcm.Open(nil, nonce, raw[headerSize+gcm.NonceSize():], raw[:headerSize])
	if err != nil {
		return nil, ErrInvalidToken
	}
	return data, nil
}

func decode(token, version string) ([]byte, error) {
	if len(token) > maxTokenChars || strings.ContainsAny(token, "\r\n") {
		return nil, ErrInvalidToken
	}
	raw, err := base64.URLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) < len(version) || string(raw[:len(version)]) != version ||
		base64.URLEncoding.EncodeToString(raw) != token {
		return nil, ErrInvalidToken
	}
	return raw, nil
}

// Encrypt encrypts bytes using a 32-byte secret key.
func Encrypt(data, key []byte) (string, error) {
	return seal(data, key, []byte("SBX1"))
}

// Decrypt authenticates and decrypts a key-based token.
func Decrypt(token string, key []byte) ([]byte, error) {
	raw, err := decode(token, "SBX1")
	if err != nil {
		return nil, err
	}
	return open(raw, key, 4)
}

// RotateKey authenticates a key token and re-encrypts it with a different key.
// The returned token uses a fresh nonce. Keep the old key until migration is complete.
func RotateKey(token string, oldKey, newKey []byte) (string, error) {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return "", ErrInvalidKey
	}
	if subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return "", ErrSameKey
	}
	data, err := Decrypt(token, oldKey)
	if err != nil {
		return "", err
	}
	defer clear(data)
	return Encrypt(data, newKey)
}

func passwordKey(password string, salt []byte) ([]byte, error) {
	if password == "" || len(password) > MaxPasswordBytes || !utf8.ValidString(password) {
		return nil, ErrInvalidPassword
	}
	return scrypt.Key([]byte(password), salt, 1<<17, 8, 1, 32)
}

// EncryptWithPassword uses scrypt and AES-256-GCM.
func EncryptWithPassword(data []byte, password string) (string, error) {
	if len(data) > MaxPlaintextBytes {
		return "", ErrDataTooLarge
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := passwordKey(password, salt)
	if err != nil {
		return "", err
	}
	defer clear(key)
	return seal(data, key, append([]byte("SBP1"), salt...))
}

// DecryptWithPassword authenticates and decrypts a password-based token.
func DecryptWithPassword(token, password string) ([]byte, error) {
	raw, err := decode(token, "SBP1")
	if err != nil || len(raw) < 20+12+16 {
		return nil, ErrInvalidToken
	}
	key, err := passwordKey(password, raw[4:20])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return open(raw, key, 20)
}
