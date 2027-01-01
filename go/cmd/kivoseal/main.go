// Command kivoseal encrypts and decrypts files using a raw key file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/MohanDholu/kivoseal/go"
)

func readKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key file must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key file must be a regular file")
	}
	key, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		clear(key)
		return nil, errors.New("key file must contain exactly 32 bytes")
	}
	return key, nil
}

func createKey(path string) error {
	key, err := kivoseal.GenerateKey()
	if err != nil {
		return err
	}
	defer clear(key)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err = f.Write(key); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	ok = true
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kivoseal keygen KEYFILE | encrypt|decrypt --key-file KEYFILE SOURCE DESTINATION")
	}
	switch args[0] {
	case "keygen":
		if len(args) != 2 {
			return errors.New("usage: kivoseal keygen KEYFILE")
		}
		return createKey(args[1])
	case "encrypt", "decrypt":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		keyFile := flags.String("key-file", "", "raw 32-byte key file")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *keyFile == "" || flags.NArg() != 2 {
			return errors.New("usage: kivoseal " + args[0] + " --key-file KEYFILE SOURCE DESTINATION")
		}
		key, err := readKey(*keyFile)
		if err != nil {
			return err
		}
		defer clear(key)
		if args[0] == "encrypt" {
			return kivoseal.EncryptFile(flags.Arg(0), flags.Arg(1), key)
		}
		return kivoseal.DecryptFile(flags.Arg(0), flags.Arg(1), key)
	default:
		return errors.New("unknown command")
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kivoseal:", err)
		os.Exit(1)
	}
}
