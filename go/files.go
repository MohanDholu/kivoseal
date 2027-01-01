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
	return fileCipherVersion(key, salt, false)
}

func fileCipherVersion(key, salt []byte, bound bool) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	derived := make([]byte, 32)
	defer clear(derived)
	info := fileInfo
	if bound {
		info = "KivoSeal file v2"
	}
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, salt, []byte(info)), derived); err != nil {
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

func fileFrameParams(header []byte, index, size uint32, aad []byte, bound bool) ([]byte, []byte) {
	nonce, frameAAD := frameParams(header, index, size)
	if bound {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(aad)))
		frameAAD = append(frameAAD, length[:]...)
		frameAAD = append(frameAAD, aad...)
	}
	return nonce, frameAAD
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
	return encryptStreamBound(source, output, key, salt, nil, false)
}

func encryptStreamBound(source io.Reader, output io.Writer, key, salt, aad []byte, bound bool) error {
	if bound && len(aad) > MaxAADBytes {
		return ErrAADTooLarge
	}
	gcm, err := fileCipherVersion(key, salt, bound)
	if err != nil {
		return err
	}
	magic := "KSF1"
	if bound {
		magic = "KSF2"
	}
	header := append([]byte(magic), salt...)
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
		nonce, frameAAD := fileFrameParams(header, index, uint32(n), aad, bound)
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(n))
		if err := writeBytes(output, size[:]); err != nil {
			return err
		}
		if cap(sealed) < n+gcm.Overhead() {
			sealed = make([]byte, 0, n+gcm.Overhead())
		}
		sealed = gcm.Seal(sealed[:0], nonce, buf[:n], frameAAD)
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
	return decryptStreamBound(source, output, key, nil, false)
}

func decryptStreamBound(source io.Reader, output io.Writer, key, aad []byte, bound bool) error {
	if bound && len(aad) > MaxAADBytes {
		return ErrAADTooLarge
	}
	header := make([]byte, 36)
	if err := readFilePart(source, header); err != nil {
		return err
	}
	magic := "KSF1"
	if bound {
		magic = "KSF2"
	}
	if string(header[:4]) != magic {
		return ErrInvalidToken
	}
	gcm, err := fileCipherVersion(key, header[4:], bound)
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
		nonce, frameAAD := fileFrameParams(header, index, size, aad, bound)
		data, err := gcm.Open(ciphertext[:0], nonce, ciphertext, frameAAD)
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
	return transformFileBound(source, destination, key, decrypting, nil, false)
}

func transformFileBound(source, destination string, key []byte, decrypting bool, aad []byte, bound bool) error {
	if bound && len(aad) > MaxAADBytes {
		return ErrAADTooLarge
	}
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
		err = decryptStreamBound(src, tmp, key, aad, bound)
	} else {
		salt := make([]byte, 32)
		if _, err = rand.Read(salt); err == nil {
			err = encryptStreamBound(src, tmp, key, salt, aad, bound)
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

// EncryptFileWithAAD encrypts a file as KSF2, binding it to external context.
func EncryptFileWithAAD(source, destination string, key, aad []byte) error {
	return transformFileBound(source, destination, key, false, aad, true)
}

// DecryptFileWithAAD authenticates and decrypts a KSF2 file.
func DecryptFileWithAAD(source, destination string, key, aad []byte) error {
	return transformFileBound(source, destination, key, true, aad, true)
}
