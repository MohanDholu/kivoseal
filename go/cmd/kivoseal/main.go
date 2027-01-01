// Command kivoseal encrypts and decrypts files using a raw key file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/MohanDholu/kivoseal/go"
	"golang.org/x/term"
)

func readKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key file must be a regular file")
	}
	initial := info
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(initial, info) {
		return nil, errors.New("key file changed while opening")
	}
	if !privatePermissions(info) {
		return nil, errors.New("key file must be accessible only to its owner")
	}
	key, err := io.ReadAll(io.LimitReader(f, 118))
	if err != nil {
		return nil, err
	}
	if len(key) == 32 {
		return key, nil
	}
	defer clear(key)
	if len(key) == 117 && string(key[:5]) == "KVP1\n" {
		password, err := prompt(false)
		if err != nil {
			return nil, err
		}
		return kivoseal.UnprotectKey(key, password)
	}
	return nil, errors.New("invalid key file")
}

func prompt(confirm bool) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("a secure terminal is required")
	}
	fmt.Fprint(os.Stderr, "Passphrase: ")
	first, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	defer clear(first)
	if confirm {
		fmt.Fprint(os.Stderr, "Confirm passphrase: ")
		second, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		defer clear(second)
		if string(first) != string(second) {
			return "", errors.New("passphrases do not match")
		}
	}
	return string(first), nil
}

func createKey(path string, protected bool) error {
	key, err := kivoseal.GenerateKey()
	if err != nil {
		return err
	}
	defer clear(key)
	if protected {
		password, err := prompt(true)
		if err != nil {
			return err
		}
		key, err = kivoseal.ProtectKey(key, password)
		if err != nil {
			return err
		}
	}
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
		return errors.New("usage: kivoseal keygen [--passphrase] KEYFILE | encrypt|decrypt --key-file KEYFILE SOURCE DESTINATION | rotate --old-key-file OLD --new-key-file NEW SOURCE DESTINATION")
	}
	switch args[0] {
	case "keygen":
		flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
		protected := flags.Bool("passphrase", false, "protect the key with a passphrase")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 {
			return errors.New("usage: kivoseal keygen [--passphrase] KEYFILE")
		}
		return createKey(flags.Arg(0), *protected)
	case "rotate":
		flags := flag.NewFlagSet("rotate", flag.ContinueOnError)
		oldFile := flags.String("old-key-file", "", "old key file")
		newFile := flags.String("new-key-file", "", "new key file")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *oldFile == "" || *newFile == "" || flags.NArg() != 2 {
			return errors.New("usage: kivoseal rotate --old-key-file OLD --new-key-file NEW SOURCE DESTINATION")
		}
		oldKey, err := readKey(*oldFile)
		if err != nil {
			return err
		}
		defer clear(oldKey)
		newKey, err := readKey(*newFile)
		if err != nil {
			return err
		}
		defer clear(newKey)
		return kivoseal.RotateFile(flags.Arg(0), flags.Arg(1), oldKey, newKey)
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
