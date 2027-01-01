package kivoseal

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
)

// reencryptWriter accepts authenticated frames from decryptStreamBound.
type reencryptWriter struct {
	output      io.Writer
	gcm         cipher.AEAD
	header, aad []byte
	bound       bool
	index       uint32
}

func newReencryptWriter(output io.Writer, key, aad []byte, bound bool) (*reencryptWriter, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := fileCipherVersion(key, salt, bound)
	if err != nil {
		return nil, err
	}
	magic := "KSF1"
	if bound {
		magic = "KSF2"
	}
	header := append([]byte(magic), salt...)
	if err := writeBytes(output, header); err != nil {
		return nil, err
	}
	return &reencryptWriter{output: output, gcm: gcm, header: header, aad: aad, bound: bound}, nil
}

func (w *reencryptWriter) frame(data []byte) error {
	nonce, aad := fileFrameParams(w.header, w.index, uint32(len(data)), w.aad, w.bound)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if err := writeBytes(w.output, size[:]); err != nil {
		return err
	}
	return writeBytes(w.output, w.gcm.Seal(nil, nonce, data, aad))
}

func (w *reencryptWriter) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if len(data) > fileChunkSize || w.index >= fileMaxChunks {
		return 0, ErrFileTooLarge
	}
	if err := w.frame(data); err != nil {
		return 0, err
	}
	w.index++
	return len(data), nil
}

func rotateFileBound(source, destination string, oldKey, newKey, aad []byte, bound bool) error {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return ErrInvalidKey
	}
	if subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return ErrSameKey
	}
	if bound && len(aad) > MaxAADBytes {
		return ErrAADTooLarge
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
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	writer, err := newReencryptWriter(tmp, newKey, aad, bound)
	if err != nil {
		return err
	}
	if err := decryptStreamBound(src, writer, oldKey, aad, bound); err != nil {
		return err
	}
	if err := writer.frame(nil); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), destination)
}

// RotateFile re-encrypts a KSF1 file to a new path with a different key.
func RotateFile(source, destination string, oldKey, newKey []byte) error {
	return rotateFileBound(source, destination, oldKey, newKey, nil, false)
}

// RotateFileWithAAD re-encrypts a KSF2 file using the original context.
func RotateFileWithAAD(source, destination string, oldKey, newKey, aad []byte) error {
	return rotateFileBound(source, destination, oldKey, newKey, aad, true)
}
