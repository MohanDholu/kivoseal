"""Exercise freshly generated Python and Go ciphertext in both directions."""
import base64
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from kivoseal import (
    Keyring, LocalKeyWrapper, decrypt, decrypt_envelope, decrypt_stream,
    decrypt_stream_with_aad, decrypt_with_aad, decrypt_with_password, encrypt,
    encrypt_envelope, encrypt_stream, encrypt_stream_with_aad, encrypt_with_aad,
    encrypt_with_password, protect_key, rewrap_envelope, rotate_key_with_aad,
    unprotect_key,
)

GO_HELPER = None
b64 = lambda value: base64.b64encode(value).decode("ascii")
unb64 = lambda value: base64.b64decode(value)


def go(op, **fields):
    request = {"op": op}
    for key, value in fields.items():
        request[key] = b64(value) if isinstance(value, bytes) else value
    result = subprocess.run([GO_HELPER], input=json.dumps(request), text=True,
                            capture_output=True, check=True)
    response = json.loads(result.stdout)
    if response.get("error"):
        raise AssertionError(f"Go operation failed: {op}")
    return response


def main():
    key, next_key, aad = os.urandom(32), os.urandom(32), b"tenant:42/record:7"
    data, password = os.urandom(4096), "interop test passphrase"
    assert unb64(go("decrypt", token=encrypt(data, key), key=key)["data"]) == data
    assert decrypt(go("encrypt", data=data, key=key)["token"], key) == data
    token = encrypt_with_aad(data, key, aad)
    assert unb64(go("decrypt_aad", token=token, key=key, aad=aad)["data"]) == data
    assert decrypt_with_aad(go("encrypt_aad", data=data, key=key, aad=aad)["token"], key, aad) == data
    rotated = go("rotate_aad", token=token, key=key, newKey=next_key, aad=aad)["token"]
    assert decrypt_with_aad(rotated, next_key, aad) == data
    assert unb64(go("decrypt_password", token=encrypt_with_password(data, password), password=password)["data"]) == data
    assert decrypt_with_password(go("encrypt_password", data=data, password=password)["token"], password) == data
    assert unb64(go("unprotect", file=protect_key(key, password), password=password)["data"]) == key
    assert unprotect_key(unb64(go("protect", key=key, password=password)["data"]), password) == key
    ring = Keyring({"old": key, "new": next_key}, "new")
    token = Keyring({"old": key}, "old").encrypt(data, aad)
    assert unb64(go("ring_decrypt", token=token, key=key, newKey=next_key, aad=aad)["data"]) == data
    assert ring.decrypt(go("ring_rotate", token=token, key=key, newKey=next_key, aad=aad)["token"], aad) == data
    assert ring.decrypt(go("ring_encrypt", data=data, key=key, newKey=next_key, aad=aad)["token"], aad) == data
    token = encrypt_envelope(data, LocalKeyWrapper(key), aad)
    assert unb64(go("envelope_decrypt", token=token, key=key, aad=aad)["data"]) == data
    rotated = go("envelope_rewrap", token=token, key=key, newKey=next_key, aad=aad)["token"]
    assert decrypt_envelope(rotated, LocalKeyWrapper(next_key), aad) == data
    token = go("envelope_encrypt", data=data, key=key, aad=aad)["token"]
    assert decrypt_envelope(token, LocalKeyWrapper(key), aad) == data
    data = os.urandom(1024 * 1024 + 123)
    for bound in (False, True):
        enc, plain = io.BytesIO(), io.BytesIO()
        if bound:
            encrypt_stream_with_aad(io.BytesIO(data), enc, key, aad)
            result = go("stream_decrypt_aad", file=enc.getvalue(), key=key, aad=aad)
            encrypted = unb64(go("stream_encrypt_aad", data=data, key=key, aad=aad)["data"])
            decrypt_stream_with_aad(io.BytesIO(encrypted), plain, key, aad)
        else:
            encrypt_stream(io.BytesIO(data), enc, key)
            result = go("stream_decrypt", file=enc.getvalue(), key=key)
            encrypted = unb64(go("stream_encrypt", data=data, key=key)["data"])
            decrypt_stream(io.BytesIO(encrypted), plain, key)
        assert unb64(result["data"]) == data and plain.getvalue() == data
    print("Python/Go interoperability passed")


def cli_interop(directory, binary):
    root = Path(directory)
    key, source = root / "key", root / "source"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    source.write_bytes(os.urandom(1024 * 1024 + 19))
    py = [sys.executable, "-m", "kivoseal.cli"]
    for index, (enc_cmd, dec_cmd) in enumerate(((py, [binary]), ([binary], py))):
        encrypted, restored = root / f"encrypted-{index}", root / f"restored-{index}"
        subprocess.run([*enc_cmd, "encrypt", "--key-file", str(key), str(source), str(encrypted)], check=True)
        subprocess.run([*dec_cmd, "decrypt", "--key-file", str(key), str(encrypted), str(restored)], check=True)
        assert source.read_bytes() == restored.read_bytes()


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        suffix = ".exe" if os.name == "nt" else ""
        GO_HELPER = str(Path(tmp) / ("interopcheck" + suffix))
        cli = str(Path(tmp) / ("kivoseal" + suffix))
        for target, path in ((GO_HELPER, "./internal/interopcheck"), (cli, "./cmd/kivoseal")):
            subprocess.run(["go", "build", "-o", target, path], cwd=root / "go", check=True)
        main()
        cli_interop(tmp, cli)
