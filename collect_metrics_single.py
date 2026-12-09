#!/usr/bin/env python3
"""
Single-cipher benchmark runner for ChaCha20, HDHL, TTEA, SPECK, and SIMON.

Run this script from the directory containing hdhl.py, TTEA.py, speck.py,
simon.py and the PyCryptodome dependency. It measures each cipher separately
and writes results/metrics_single.csv and results/metrics_single_report.txt.

Note: results are measurements from this run; this script does not use
hardcoded benchmark values.
"""
import argparse
import csv
import os
import statistics
import time
import tracemalloc
from pathlib import Path

import psutil
from Crypto.Cipher import ChaCha20

from hdhl import HDHL
from TTEA import TTEA
from speck import SpeckCipher
from simon import SimonCipher


SIZES_DEFAULT = [100, 1000, 10000]
WARMUP_DEFAULT = 2
ITERS_DEFAULT = 15
AVALANCHE_TRIALS_DEFAULT = 40


# ------------------------------------------------------------------
# Simulated IoT sensor payloads (identical generator to collect_metrics.py)
# ------------------------------------------------------------------
import random as _random

SENSOR_SEED = 42  # fixed seed so every run uses identical payloads


def generate_sensor_payload(size: int, seed: int = SENSOR_SEED) -> str:
    """
    Build a simulated IoT telemetry payload of exactly `size` bytes (ASCII).

    Each line is one sensor reading in CSV form:
        device_id,timestamp,temperature_C,humidity_pct,pressure_hPa
    e.g.
        dev-03,2026-12-09T10:00:05Z,21.47,48.20,1013.25
    Readings follow small random walks so values look like real telemetry.
    The text is cut (or padded with readings) to exactly `size` bytes.
    """
    rng = _random.Random(seed)
    lines, total = [], 0
    temp, hum, pres = 21.0, 50.0, 1013.0
    t = 0
    while total < size:
        temp = min(40.0, max(-10.0, temp + rng.uniform(-0.3, 0.3)))
        hum = min(100.0, max(0.0, hum + rng.uniform(-1.0, 1.0)))
        pres = min(1050.0, max(950.0, pres + rng.uniform(-0.5, 0.5)))
        dev = rng.randint(1, 8)
        line = (f"dev-{dev:02d},2026-12-09T10:{t // 60:02d}:{t % 60:02d}Z,"
                f"{temp:.2f},{hum:.2f},{pres:.2f}\n")
        lines.append(line)
        total += len(line)
        t += 5
    return "".join(lines)[:size]


def sensor_bytes(size: int) -> bytes:
    return generate_sensor_payload(size).encode("ascii")



def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("Invalid padded plaintext length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]


class ChaCha20Adapter:
    """Nonce-prefixed ChaCha20 adapter with a common bytes-in/bytes-out API."""
    def __init__(self):
        self.key = os.urandom(32)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + ChaCha20.new(key=self.key, nonce=nonce).encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        nonce, body = ciphertext[:12], ciphertext[12:]
        return ChaCha20.new(key=self.key, nonce=nonce).decrypt(body)

    def encrypt_fixed_nonce(self, plaintext: bytes) -> bytes:
        # Used only for avalanche testing, so nonce changes do not dominate
        # the ciphertext difference. A fresh key is created per benchmark run.
        nonce = b"\x00" * 12
        return ChaCha20.new(key=self.key, nonce=nonce).encrypt(plaintext)


class BlockCipherAdapter:
    """Adapter for the integer-block SPECK/SIMON implementations in the source."""
    def __init__(self, cipher):
        self.cipher = cipher
        self.block_size = 16

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = pkcs7_pad(plaintext, self.block_size)
        out = bytearray()
        for offset in range(0, len(padded), self.block_size):
            block = int.from_bytes(padded[offset:offset + self.block_size], "big")
            encrypted = self.cipher.encrypt(block)
            out.extend(int(encrypted).to_bytes(self.block_size, "big"))
        return bytes(out)

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % self.block_size:
            raise ValueError("Ciphertext length must be a multiple of 16 bytes")
        out = bytearray()
        for offset in range(0, len(ciphertext), self.block_size):
            block = int.from_bytes(ciphertext[offset:offset + self.block_size], "big")
            decrypted = self.cipher.decrypt(block)
            out.extend(int(decrypted).to_bytes(self.block_size, "big"))
        return pkcs7_unpad(bytes(out), self.block_size)


class NativeBytesAdapter:
    """Adapter for HDHL/TTEA classes whose encrypt/decrypt accept bytes."""
    def __init__(self, cipher):
        self.cipher = cipher

    def encrypt(self, plaintext: bytes) -> bytes:
        result = self.cipher.encrypt(plaintext)
        if isinstance(result, bytes):
            return result
        if isinstance(result, bytearray):
            return bytes(result)
        raise TypeError(
            f"{type(self.cipher).__name__}.encrypt() returned {type(result).__name__}, "
            "expected bytes. Adapt this wrapper to the cipher's actual API."
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        result = self.cipher.decrypt(ciphertext)
        if isinstance(result, bytes):
            return result
        if isinstance(result, bytearray):
            return bytes(result)
        raise TypeError(
            f"{type(self.cipher).__name__}.decrypt() returned {type(result).__name__}, "
            "expected bytes. Adapt this wrapper to the cipher's actual API."
        )


def make_chacha20():
    return ChaCha20Adapter()


def make_hdhl():
    return NativeBytesAdapter(HDHL(os.urandom(16)))


def make_ttea():
    return NativeBytesAdapter(TTEA(os.urandom(16)))


def make_speck():
    return BlockCipherAdapter(SpeckCipher(int.from_bytes(os.urandom(16), "big")))


def make_simon():
    return BlockCipherAdapter(SimonCipher(int.from_bytes(os.urandom(16), "big")))


CIPHERS = [
    ("ChaCha20", make_chacha20),
    ("HDHL", make_hdhl),
    ("TTEA", make_ttea),
    ("SIMON", make_simon),
    ("SPECK", make_speck),
]


def hamming_distance_bytes(a: bytes, b: bytes) -> int:
    """Count differing bits in two equal-length byte strings.

    Uses bin(...).count("1") instead of int.bit_count(), so it also works
    on Python versions that do not provide int.bit_count().
    """
    if len(a) != len(b):
        raise ValueError(
            f"Cannot compare outputs of different lengths: {len(a)} and {len(b)} bytes"
        )
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def percentile95(values):
    if len(values) < 20:
        return max(values)
    return statistics.quantiles(values, n=20)[-1]


def bench_timing(factory, sizes, iterations, warmup):
    results = {}
    for size in sizes:
        plaintext = sensor_bytes(size)
        cipher = factory()
        try:
            for _ in range(warmup):
                ciphertext = cipher.encrypt(plaintext)
                recovered = cipher.decrypt(ciphertext)
                if recovered != plaintext:
                    raise RuntimeError(f"Round-trip validation failed for {size} bytes")

            enc_times, dec_times = [], []
            for _ in range(iterations):
                start = time.perf_counter()
                ciphertext = cipher.encrypt(plaintext)
                enc_end = time.perf_counter()
                recovered = cipher.decrypt(ciphertext)
                dec_end = time.perf_counter()
                if recovered != plaintext:
                    raise RuntimeError(f"Round-trip validation failed for {size} bytes")
                enc_times.append((enc_end - start) * 1000)
                dec_times.append((dec_end - enc_end) * 1000)

            mean_enc = statistics.mean(enc_times)
            mean_dec = statistics.mean(dec_times)
            kb = size / 1024.0
            results[size] = {
                "enc_mean_ms": mean_enc,
                "enc_p95_ms": percentile95(enc_times),
                "enc_stdev_ms": statistics.pstdev(enc_times),
                "dec_mean_ms": mean_dec,
                "dec_p95_ms": percentile95(dec_times),
                "dec_stdev_ms": statistics.pstdev(dec_times),
                "latency_ms_per_kb": mean_enc / kb,
                "throughput_kb_per_s": kb / (mean_enc / 1000.0),
            }
        finally:
            close = getattr(cipher, "close", None)
            if callable(close):
                close()
    return results


def bench_cpu_memory(factory, sizes, iterations=8):
    process = psutil.Process(os.getpid())
    results = {}
    for size in sizes:
        plaintext = sensor_bytes(size)
        cipher = factory()
        try:
            for _ in range(2):
                cipher.decrypt(cipher.encrypt(plaintext))
            rss_before = process.memory_info().rss / 1024.0
            cpu_before = process.cpu_times()
            tracemalloc.start()
            start = time.perf_counter()
            for _ in range(iterations):
                ciphertext = cipher.encrypt(plaintext)
                cipher.decrypt(ciphertext)
            elapsed = time.perf_counter() - start
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            cpu_after = process.cpu_times()
            rss_after = process.memory_info().rss / 1024.0
            cpu_used = (
                cpu_after.user - cpu_before.user
                + cpu_after.system - cpu_before.system
            )
            results[size] = {
                "cpu_pct": (cpu_used / elapsed) * 100.0 if elapsed else 0.0,
                "rss_delta_kb": rss_after - rss_before,
                "peak_kb": peak / 1024.0,
            }
        finally:
            if tracemalloc.is_tracing():
                tracemalloc.stop()
            close = getattr(cipher, "close", None)
            if callable(close):
                close()
    return results


def avalanche_encryptor(name, factory):
    cipher = factory()
    if name == "ChaCha20":
        return cipher, cipher.encrypt_fixed_nonce
    return cipher, cipher.encrypt


def bench_avalanche(name, factory, trials, plain_size=360):
    plaintext = sensor_bytes(plain_size)
    cipher, encrypt_fn = avalanche_encryptor(name, factory)
    flips_pct = []
    bit_counts = []
    try:
        for i in range(trials):
            # flip positions spread evenly across the whole payload
            byte_index = (i * len(plaintext)) // trials
            bit_offset = i % 8
            changed = bytearray(plaintext)
            changed[byte_index] ^= 1 << bit_offset
            c1 = encrypt_fn(plaintext)
            c2 = encrypt_fn(bytes(changed))
            if isinstance(cipher, ChaCha20Adapter):
                # encrypt_fixed_nonce returns ciphertext only (nonce excluded).
                pass
            differing = hamming_distance_bytes(c1, c2)
            total_bits = max(len(c1), len(c2)) * 8
            flips_pct.append(differing / total_bits * 100.0 if total_bits else 0.0)
            bit_counts.append(total_bits)
        return {
            "mean_pct": statistics.mean(flips_pct),
            "stdev_pct": statistics.pstdev(flips_pct),
            "min_pct": min(flips_pct),
            "max_pct": max(flips_pct),
            "n_bits": bit_counts[0],
            "trials": trials,
        }
    finally:
        close = getattr(cipher, "close", None)
        if callable(close):
            close()


def write_outputs(results, sizes, outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    txt_path = outdir / "metrics_single_report.txt"
    csv_path = outdir / "metrics_single.csv"

    lines = [
        "=" * 82,
        "SecureText — Single-Cipher Metrics Report",
        f"Generated: {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        f"Payload sizes: {sizes} B (simulated IoT sensor CSV, seed={SENSOR_SEED})",
        "=" * 82,
    ]
    csv_rows = [["metric_group", "cipher", "size_or_cipher", "key", "value", "unit"]]

    for name, result in results.items():
        lines.extend(["", "=" * 82, name, "=" * 82])
        timing = result["timing"]
        lines.extend([
            "",
            "[1,2,3] Encryption / Decryption Time, Latency, Throughput",
            f"  {'size':>6} {'enc(ms)':>9} {'enc p95':>9} {'dec(ms)':>9} "
            f"{'dec p95':>9} {'lat(ms/KB)':>11} {'tp(KB/s)':>10}",
        ])
        for size in sizes:
            row = timing[size]
            lines.append(
                f"  {size:>6} {row['enc_mean_ms']:>9.3f} {row['enc_p95_ms']:>9.3f} "
                f"{row['dec_mean_ms']:>9.3f} {row['dec_p95_ms']:>9.3f} "
                f"{row['latency_ms_per_kb']:>11.3f} {row['throughput_kb_per_s']:>10.2f}"
            )
            for key, unit in [
                ("enc_mean_ms", "ms"), ("enc_p95_ms", "ms"),
                ("enc_stdev_ms", "ms"), ("dec_mean_ms", "ms"),
                ("dec_p95_ms", "ms"), ("dec_stdev_ms", "ms"),
                ("latency_ms_per_kb", "ms/KB"),
                ("throughput_kb_per_s", "KB/s"),
            ]:
                csv_rows.append(["timing", name, size, key, f"{row[key]:.6f}", unit])

        memory = result["cpu_mem"]
        lines.extend([
            "",
            "[4] CPU / Memory",
            f"  {'size':>6} {'CPU(%)':>9} {'RSS_d(KB)':>12} {'peak(KB)':>12}",
        ])
        for size in sizes:
            row = memory[size]
            lines.append(
                f"  {size:>6} {row['cpu_pct']:>9.2f} {row['rss_delta_kb']:>12.1f} "
                f"{row['peak_kb']:>12.1f}"
            )
            for key, unit in [
                ("cpu_pct", "%"), ("rss_delta_kb", "KB"), ("peak_kb", "KB")
            ]:
                csv_rows.append(["cpu_mem", name, size, key, f"{row[key]:.6f}", unit])

        av = result["avalanche"]
        lines.extend([
            "",
            "[5] Avalanche effect (single-cipher output)",
            f"  mean       : {av['mean_pct']:.2f}%",
            f"  stdev      : {av['stdev_pct']:.2f}%",
            f"  range      : [{av['min_pct']:.2f}%, {av['max_pct']:.2f}%]",
            f"  compared   : {av['n_bits']} output bits",
            f"  trials     : {av['trials']}",
        ])
        for key, unit in [
            ("mean_pct", "%"), ("stdev_pct", "%"), ("min_pct", "%"),
            ("max_pct", "%"), ("n_bits", "bits"), ("trials", "count")
        ]:
            csv_rows.append(["avalanche", name, "", key, av[key], unit])

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(csv_rows)
    return txt_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="Evaluate each cipher separately.")
    parser.add_argument("--sizes", nargs="+", type=int, default=SIZES_DEFAULT)
    parser.add_argument("--iters", type=int, default=ITERS_DEFAULT)
    parser.add_argument("--warmup", type=int, default=WARMUP_DEFAULT)
    parser.add_argument("--avalanche-trials", type=int, default=AVALANCHE_TRIALS_DEFAULT)
    parser.add_argument("--outdir", default="results")
    parser.add_argument(
        "--ciphers", nargs="+",
        choices=["ChaCha20", "HDHL", "TTEA", "SIMON", "SPECK"],
        default=["ChaCha20", "TTEA", "HDHL", "SIMON", "SPECK"],
        help="Choose one or more ciphers; default evaluates all five."
    )
    args = parser.parse_args()

    selected = {name: factory for name, factory in CIPHERS if name in args.ciphers}
    results = {}
    print("=" * 82)
    print("SecureText — single-cipher evaluation")
    print(f"sizes={args.sizes}")
    print("=" * 82)

    for name, factory in selected.items():
        print(f"\n>>> {name}")
        print("     [1-3] timing / latency / throughput ...", flush=True)
        try:
            timing = bench_timing(factory, args.sizes, args.iters, args.warmup)
            print(f"         OK ({len(timing)} sizes)", flush=True)
            print("     [4] CPU / memory ...", flush=True)
            cpu_mem = bench_cpu_memory(factory, args.sizes)
            print(f"         OK ({len(cpu_mem)} sizes)", flush=True)
            print("     [5] avalanche effect ...", flush=True)
            avalanche = bench_avalanche(name, factory, args.avalanche_trials)
            print("         OK", flush=True)
            results[name] = {
                "timing": timing,
                "cpu_mem": cpu_mem,
                "avalanche": avalanche,
            }
        except Exception as exc:
            print(f"         FAILED: {type(exc).__name__}: {exc}", flush=True)

    if not results:
        raise SystemExit("No cipher completed successfully; check implementation APIs and dependencies.")

    txt_path, csv_path = write_outputs(results, args.sizes, Path(args.outdir))
    print("\n" + "=" * 82)
    print("RESULTS")
    print("=" * 82)
    print(txt_path.read_text(encoding="utf-8"), end="")
    print(f"CSV written: {csv_path}")
    print(f"Report written: {txt_path}")


if __name__ == "__main__":
    main()
