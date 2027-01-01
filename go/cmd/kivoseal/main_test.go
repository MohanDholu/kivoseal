package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	key, src, enc, out := filepath.Join(dir, "key"), filepath.Join(dir, "src"), filepath.Join(dir, "enc"), filepath.Join(dir, "out")
	if err := os.WriteFile(src, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", key}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", key}); err == nil {
		t.Fatal("key overwritten")
	}
	if err := run([]string{"encrypt", "--key-file", key, src, enc}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"decrypt", "--key-file", key, enc, out}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil || string(data) != "hello" {
		t.Fatal(err)
	}
	if err := run([]string{"decrypt", "--key-file", key, enc, out}); err == nil {
		t.Fatal("output overwritten")
	}
}

func TestCLIRotate(t *testing.T) {
	dir := t.TempDir()
	old, next, src, enc, rot, out := filepath.Join(dir, "old"), filepath.Join(dir, "new"), filepath.Join(dir, "src"), filepath.Join(dir, "enc"), filepath.Join(dir, "rot"), filepath.Join(dir, "out")
	if err := os.WriteFile(src, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"keygen", old}, {"keygen", next}, {"encrypt", "--key-file", old, src, enc},
		{"rotate", "--old-key-file", old, "--new-key-file", next, enc, rot}, {"decrypt", "--key-file", next, rot, out}} {
		if err := run(args); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(out)
	if err != nil || string(data) != "hello" {
		t.Fatal(err)
	}
}
