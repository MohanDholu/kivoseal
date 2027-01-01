package kivoseal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRotateFiles(t *testing.T) {
	dir := t.TempDir()
	src, enc, rot, out, bad := filepath.Join(dir, "src"), filepath.Join(dir, "enc"), filepath.Join(dir, "rot"), filepath.Join(dir, "out"), filepath.Join(dir, "bad")
	data := bytes.Repeat([]byte("hello"), 300000)
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	old, next := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	for _, bound := range []bool{false, true} {
		var err error
		if bound {
			err = EncryptFileWithAAD(src, enc, old, []byte("record"))
			if err == nil {
				err = RotateFileWithAAD(enc, rot, old, next, []byte("record"))
			}
			if err == nil {
				err = DecryptFileWithAAD(rot, out, next, []byte("record"))
			}
			if wrong := RotateFileWithAAD(enc, bad, old, next, []byte("wrong")); wrong == nil {
				t.Fatal("wrong context accepted")
			}
		} else {
			err = EncryptFile(src, enc, old)
			if err == nil {
				err = RotateFile(enc, rot, old, next)
			}
			if err == nil {
				err = DecryptFile(rot, out, next)
			}
			if same := RotateFile(enc, bad, old, old); same != ErrSameKey {
				t.Fatal("same key accepted")
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
		damaged, err := os.ReadFile(enc)
		if err != nil {
			t.Fatal(err)
		}
		damaged[len(damaged)-1] ^= 1
		if err = os.WriteFile(enc, damaged, 0600); err != nil {
			t.Fatal(err)
		}
		if bound {
			err = RotateFileWithAAD(enc, bad, old, next, []byte("record"))
		} else {
			err = RotateFile(enc, bad, old, next)
		}
		if err == nil {
			t.Fatal("corrupt file accepted")
		}
		if _, err = os.Stat(bad); !os.IsNotExist(err) {
			t.Fatal("partial output exists")
		}
		for _, p := range []string{enc, rot, out} {
			if err = os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	}
}
