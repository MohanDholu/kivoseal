"""Measure in-memory KSF1 streams. Run with python benchmarks/streaming.py."""
import io
import statistics
import time
import tracemalloc

from kivoseal.files import _decrypt_stream, _encrypt_stream

SIZE = 16 * 1024 * 1024
key, salt, data = bytes(32), bytes(32), bytes(SIZE)
encrypted = io.BytesIO()
_encrypt_stream(io.BytesIO(data), encrypted, key, salt)
ciphertext = encrypted.getvalue()


class Sink:
    def write(self, value):
        return len(value)


for name, operation in (
    ("encrypt", lambda: _encrypt_stream(io.BytesIO(data), Sink(), key, salt)),
    ("decrypt", lambda: _decrypt_stream(io.BytesIO(ciphertext), Sink(), key)),
):
    times = []
    tracemalloc.start()
    for _ in range(5):
        start = time.perf_counter()
        operation()
        times.append(time.perf_counter() - start)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    seconds = statistics.median(times)
    print(f"{name}: {SIZE / 1024**2 / seconds:.1f} MiB/s, peak traced {peak / 1024**2:.2f} MiB")
