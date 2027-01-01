package kivoseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/hkdf"
)

const (
	fileChunkSize = 1024 * 1024
	fileMaxChunks = 65536
	fileInfo      = "KivoSeal file v1"
)

var ErrFileTooLarge = errors.New("file exceeds the 64 GiB limit")

func fileCipher(key, salt []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	derived := make([]byte, 32)
	defer clear(derived)
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, salt, []byte(fileInfo)), derived); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func frameParams(header []byte, index, size uint32) ([]byte, []byte) {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[8:], index)
	aad := make([]byte, len(header)+8)
	copy(aad, header)
	binary.BigEndian.PutUint32(aad[len(header):], index)
	binary.BigEndian.PutUint32(aad[len(header)+4:], size)
	return nonce, aad
}

func writeBytes(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func encryptStream(source io.Reader, output io.Writer, key, salt []byte) error {
	gcm, err := fileCipher(key, salt)
	if err != nil {
		return err
	}
	header := append([]byte("KSF1"), salt...)
	if err := writeBytes(output, header); err != nil {
		return err
	}
	buf := make([]byte, fileChunkSize)
	defer clear(buf)
	var sealed []byte
	var index uint32
	for {
		n, readErr := io.ReadFull(source, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n > 0 && index >= fileMaxChunks {
			return ErrFileTooLarge
		}
		nonce, aad := frameParams(header, index, uint32(n))
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(n))
		if err := writeBytes(output, size[:]); err != nil {
			return err
		}
		if cap(sealed) < n+gcm.Overhead() {
			sealed = make([]byte, 0, n+gcm.Overhead())
		}
		sealed = gcm.Seal(sealed[:0], nonce, buf[:n], aad)
		if err := writeBytes(output, sealed); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		index++
	}
}

func readFilePart(source io.Reader, data []byte) error {
	_, err := io.ReadFull(source, data)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return ErrInvalidToken
	}
	return err
}

func decryptStream(source io.Reader, output io.Writer, key []byte) error {
	header := make([]byte, 36)
	if err := readFilePart(source, header); err != nil {
		return err
	}
	if string(header[:4]) != "KSF1" {
		return ErrInvalidToken
	}
	gcm, err := fileCipher(key, header[4:])
	if err != nil {
		return err
	}
	var index uint32
	var cipherBuffer []byte
	defer func() { clear(cipherBuffer) }()
	for {
		var sizeBytes [4]byte
		if err := readFilePart(source, sizeBytes[:]); err != nil {
			return err
		}
		size := binary.BigEndian.Uint32(sizeBytes[:])
		if size > fileChunkSize || (size > 0 && index >= fileMaxChunks) {
			return ErrInvalidToken
		}
		if needed := int(size) + gcm.Overhead(); len(cipherBuffer) < needed {
			cipherBuffer = make([]byte, needed)
		}
		ciphertext := cipherBuffer[:int(size)+gcm.Overhead()]
		if err := readFilePart(source, ciphertext); err != nil {
			return err
		}
		nonce, aad := frameParams(header, index, size)
		data, err := gcm.Open(ciphertext[:0], nonce, ciphertext, aad)
		if err != nil {
			return ErrInvalidToken
		}
		if size == 0 {
			var trailing [1]byte
			n, err := io.ReadFull(source, trailing[:])
			if n != 0 {
				return ErrInvalidToken
			}
			if err != io.EOF {
				return err
			}
			return nil
		}
		err = writeBytes(output, data)
		clear(data)
		if err != nil {
			return err
		}
		index++
	}
}

func transformFile(source, destination string, key []byte, decrypting bool) error {
	if len(key) != 32 {
		return ErrInvalidKey
	}
	if _, err := os.Lstat(destination); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".kivoseal-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	defer tmp.Close()
	if decrypting {
		err = decryptStream(src, tmp, key)
	} else {
		salt := make([]byte, 32)
		if _, err = rand.Read(salt); err == nil {
			err = encryptStream(src, tmp, key, salt)
		}
	}
	if err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	// Linking publishes the complete file without overwriting an existing path.
	return os.Link(name, destination)
}

// EncryptFile encrypts source to a new destination. Existing files are never replaced.
func EncryptFile(source, destination string, key []byte) error {
	return transformFile(source, destination, key, false)
}

// DecryptFile authenticates and decrypts source to a new destination.
func DecryptFile(source, destination string, key []byte) error {
	return transformFile(source, destination, key, true)
}
