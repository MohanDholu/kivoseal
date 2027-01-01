"""Command-line file encryption. Key files contain raw or protected keys."""
import argparse
import getpass
import os
import stat
import sys
import warnings

from . import (decrypt_file, encrypt_file, generate_key, protect_key, unprotect_key, rotate_file)


def _prompt(confirm=False) -> str:
    # getpass otherwise falls back to an echoing input stream.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("Passphrase: ")
            if confirm and password != getpass.getpass("Confirm passphrase: "):
                raise ValueError("passphrases do not match")
            return password
        except getpass.GetPassWarning as exc:
            raise ValueError("a secure terminal is required") from exc


def _read_key(path: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("key file must be a regular file")
        if os.name == "posix" and info.st_mode & 0o077:
            raise ValueError("key file must be accessible only to its owner")
        key = stream.read(118)
    if len(key) == 32:
        return key
    if len(key) == 117 and key.startswith(b"KVP1\n"):
        return unprotect_key(key, _prompt())
    raise ValueError("invalid key file")


def _create_key(path: str, protected=False) -> None:
    key = generate_key()
    if protected:
        key = protect_key(key, _prompt(confirm=True))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(key)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(path)
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="kivoseal", description="Encrypt and decrypt files.")
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a new key file")
    keygen.add_argument("--passphrase", action="store_true", help="protect the key with a passphrase")
    keygen.add_argument("key_file")
    for name in ("encrypt", "decrypt"):
        command = commands.add_parser(name)
        command.add_argument("--key-file", required=True)
        command.add_argument("source")
        command.add_argument("destination")
    rotate = commands.add_parser("rotate", help="rotate a KSF1 file to a new key")
    rotate.add_argument("--old-key-file", required=True)
    rotate.add_argument("--new-key-file", required=True)
    rotate.add_argument("source")
    rotate.add_argument("destination")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            _create_key(args.key_file, args.passphrase)
        elif args.command == "rotate":
            rotate_file(args.source, args.destination, _read_key(args.old_key_file), _read_key(args.new_key_file))
        else:
            key = _read_key(args.key_file)
            operation = encrypt_file if args.command == "encrypt" else decrypt_file
            operation(args.source, args.destination, key)
    except (OSError, ValueError, EOFError) as exc:
        print(f"kivoseal: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
