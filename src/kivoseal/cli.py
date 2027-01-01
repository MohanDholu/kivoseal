"""Command-line file encryption. Key files contain 32 raw bytes."""
import argparse
import os
import stat
import sys

from . import decrypt_file, encrypt_file, generate_key


def _read_key(path: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("key file must be a regular file")
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("key file must contain exactly 32 bytes")
    return key


def _create_key(path: str) -> None:
    key = generate_key()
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
    keygen = commands.add_parser("keygen", help="create a new raw key file")
    keygen.add_argument("key_file")
    for name in ("encrypt", "decrypt"):
        command = commands.add_parser(name)
        command.add_argument("--key-file", required=True)
        command.add_argument("source")
        command.add_argument("destination")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            _create_key(args.key_file)
        else:
            key = _read_key(args.key_file)
            operation = encrypt_file if args.command == "encrypt" else decrypt_file
            operation(args.source, args.destination, key)
    except (OSError, ValueError) as exc:
        print(f"kivoseal: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
