package kivoseal

import (
	"crypto/rand"
	"io"
)

// EncryptStream encrypts blocking streams as KSF1. Discard partial output on error.
func EncryptStream(source io.Reader, destination io.Writer, key []byte) error {
	return encryptPublicStream(source, destination, key, nil, false)
}

// DecryptStream decrypts KSF1. Discard output if authentication fails.
func DecryptStream(source io.Reader, destination io.Writer, key []byte) error {
	return decryptStreamBound(source, destination, key, nil, false)
}

// EncryptStreamWithAAD encrypts KSF2 with external context.
func EncryptStreamWithAAD(source io.Reader, destination io.Writer, key, aad []byte) error {
	return encryptPublicStream(source, destination, key, aad, true)
}

// DecryptStreamWithAAD decrypts KSF2. Discard output if authentication fails.
func DecryptStreamWithAAD(source io.Reader, destination io.Writer, key, aad []byte) error {
	return decryptStreamBound(source, destination, key, aad, true)
}

func encryptPublicStream(source io.Reader, destination io.Writer, key, aad []byte, bound bool) error {
	if len(key) != 32 {
		return ErrInvalidKey
	}
	if bound && len(aad) > MaxAADBytes {
		return ErrAADTooLarge
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	return encryptStreamBound(source, destination, key, salt, aad, bound)
}
