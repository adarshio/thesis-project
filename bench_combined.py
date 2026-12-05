# bench_combined.py.py

import os
import json
import math
import time
import socket
import threading
import statistics
import tracemalloc

import psutil

import hybrid_a
import hybrid_b
from hybrid_a import ChaCha20Part, SPECKPart, SIMONPart, HDHLPart
from hybrid_b import TTEAPart



def make_A():
    return hybrid_a.ParallelHybridCipher(
        os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16),
    )

def make_B():
    return hybrid_b.ParallelHybridCipher(
        os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16),
    )


def flatten_no_nonce(ct: bytes, nonce_len: int = 12) -> bytes:
    """Concatenate all 4 parts' ciphertext bodies, stripping ChaCha20 nonce."""
    d = json.loads(ct.decode())
    parts = []
    for k in sorted(d):
        b = bytes.fromhex(d[k])
        if k == "chacha":
            b = b[nonce_len:]
        parts.append(b)
    return b"".join(parts)


def hamming(a: bytes, b: bytes):
    if len(a) < len(b):
        a += b"\x00" * (len(b) - len(a))
    elif len(b) < len(a):
        b += b"\x00" * (len(a) - len(b))
    x = int.from_bytes(a, "big") ^ int.from_bytes(b, "big")
    return bin(x).count("1"), max(len(a), len(b)) * 8


def binom_pmf(k, n, p=0.5):
    if k < 0 or k > n:
        return 0.0
    if n > 1000:
        mu, sg = n * p, math.sqrt(n * p * (1 - p))
        if sg == 0:
            return 1.0 if k == mu else 0.0
        z = (k + 0.5 - mu) / sg
        return (1.0 / (sg * math.sqrt(2 * math.pi))) * math.exp(-0.5 * z * z)
    lp = (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
          + k * math.log(p) + (n - k) * math.log(1 - p))
    return math.exp(lp) if lp > -745 else 0.0


def hellinger_stats(flips):
    pct   = [(d / n) * 100.0 for (d, n) in flips]
    n_rep = flips[0][1]
    emp = {}
    for d, _ in flips:
        emp[d] = emp.get(d, 0) + 1
    total = len(flips)
    s = 0.0
    for k, v in emp.items():
        s += (math.sqrt(v / total) - math.sqrt(binom_pmf(k, n_rep, 0.5))) ** 2
    h = min(1.0, math.sqrt(s / 2.0)) if s > 0 else 0.0
    return {
        "mean": statistics.mean(pct),
        "stdev": statistics.pstdev(pct) if len(pct) > 1 else 0.0,
        "min": min(pct), "max": max(pct),
        "hellinger": h,
        "n_bits": n_rep,
        "trials": len(flips),
    }



def bench_timing(factory, sizes, n_iter=15, warmup=2):
    out = {}
    for size in sizes:
        text = "A" * size
        c = factory()
        try:
            for _ in range(warmup):
                c.decrypt(c.encrypt(text))
            enc, dec = [], []
            for _ in range(n_iter):
                t0 = time.perf_counter();  ct = c.encrypt(text);  t1 = time.perf_counter()
                c.decrypt(ct);  t2 = time.perf_counter()
                enc.append((t1 - t0) * 1e3)
                dec.append((t2 - t1) * 1e3)
            em, dm = statistics.mean(enc), statistics.mean(dec)
            kb = max(size, 1) / 1024
            out[size] = {
                "enc_mean":  em,
                "enc_p95":   statistics.quantiles(enc, n=20)[-1],
                "enc_stdev": statistics.pstdev(enc),
                "dec_mean":  dm,
                "dec_p95":   statistics.quantiles(dec, n=20)[-1],
                "latency":   em / kb,
                "throughput": kb / (em / 1e3),
            }
        finally:
            c.close()
    return out


def bench_cpu_mem(factory, sizes, n_iter=8):
    proc = psutil.Process(os.getpid())
    out = {}
    for size in sizes:
        text = "A" * size
        c = factory()
        try:
            for _ in range(2):
                c.decrypt(c.encrypt(text))
            rss0, cpu0 = proc.memory_info().rss / 1024, proc.cpu_times()
            tracemalloc.start()
            t0 = time.perf_counter()
            for _ in range(n_iter):
                c.decrypt(c.encrypt(text))
            elapsed = time.perf_counter() - t0
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            cpu1, rss1 = proc.cpu_times(), proc.memory_info().rss / 1024
            used = (cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)
            out[size] = {
                "cpu":     (used / elapsed) * 100.0 if elapsed else 0.0,
                "rss_kb":  rss1 - rss0,
                "peak_kb": peak,
            }
        finally:
            c.close()
    return out


def bench_network(factory, sizes):
    out = {}
    for size in sizes:
        text = "A" * size
        c = factory()
        try:
            payload = c.encrypt(text)
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0)); srv.listen(1)
            port = srv.getsockname()[1]
            got = {"ok": False}

            def srv_thread():
                conn, _ = srv.accept()
                with conn:
                    buf = b""
                    while len(buf) < len(payload):
                        ch = conn.recv(65536)
                        if not ch:
                            break
                        buf += ch
                    got["ok"] = (buf == payload)
                    conn.sendall(buf)

            th = threading.Thread(target=srv_thread, daemon=True); th.start()
            cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cli.connect(("127.0.0.1", port))
            sent = cli.send(payload)
            recv = b""
            while len(recv) < sent:
                ch = cli.recv(65536)
                if not ch:
                    break
                recv += ch
            cli.close(); th.join(timeout=2); srv.close()
            out[size] = {
                "sent": sent, "recv": len(recv),
                "expansion": sent / max(len(text.encode()), 1),
                "ok": got["ok"],
            }
        finally:
            c.close()
    return out


def avalanche_per_cipher(encrypt_fn, plain: bytes, trials=40):
    flips = []
    for i in range(trials):
        bit = (i * 7 + 3) % (len(plain) * 8)
        bi, bo = divmod(bit, 8)
        m = bytearray(plain)
        m[bi] ^= (1 << bo)
        c1 = encrypt_fn(plain)
        c2 = encrypt_fn(bytes(m))
        d, n = hamming(c1, c2)
        flips.append((d, n))
    return flips


def bench_avalanche_per_component_a():
    plain  = ("The quick brown fox jumps over the lazy dog. " * 8).encode()
    chacha = ChaCha20Part(os.urandom(32))
    hdhl   = HDHLPart(os.urandom(16))
    speck  = SPECKPart(os.urandom(16))
    simon  = SIMONPart(os.urandom(16))
    return {
        "ChaCha20": hellinger_stats(avalanche_per_cipher(lambda p: chacha.encrypt(p)[12:], plain)),
        "HDHL":     hellinger_stats(avalanche_per_cipher(hdhl.encrypt,  plain)),
        "SPECK":    hellinger_stats(avalanche_per_cipher(speck.encrypt, plain)),
        "SIMON":    hellinger_stats(avalanche_per_cipher(simon.encrypt, plain)),
    }


def bench_avalanche_per_component_b():
    plain  = ("The quick brown fox jumps over the lazy dog. " * 8).encode()
    chacha = ChaCha20Part(os.urandom(32))
    ttea   = TTEAPart(os.urandom(16))
    speck  = SPECKPart(os.urandom(16))
    simon  = SIMONPart(os.urandom(16))
    return {
        "ChaCha20": hellinger_stats(avalanche_per_cipher(lambda p: chacha.encrypt(p)[12:], plain)),
        "TTEA":     hellinger_stats(avalanche_per_cipher(ttea.encrypt, plain)),
        "SPECK":    hellinger_stats(avalanche_per_cipher(speck.encrypt, plain)),
        "SIMON":    hellinger_stats(avalanche_per_cipher(simon.encrypt, plain)),
    }


def bench_avalanche_hybrid(factory, plain_size_bytes=4096, trials=40):
    """
    End-to-end hybrid avalanche:
      - build one 4 KB plaintext (latin-1 so any byte round-trips as str)
      - flip ONE bit per trial in the WHOLE plaintext
      - encrypt full hybrid twice
      - strip ChaCha20 nonce from both ciphertexts
      - concatenate the remaining body across all 4 parts
      - Hamming distance of the two full ciphertexts
    Because CBC mode is used for the block ciphers, one flipped bit in
    any part cascades through every subsequent block of that part.
    """
    plain_raw = os.urandom(plain_size_bytes)
    plain_str = plain_raw.decode("latin-1")

    cipher = factory()
    try:
        flips = []
        for i in range(trials):
            bit_idx = (i * 37 + 5) % (len(plain_raw) * 8)
            bi, bo = divmod(bit_idx, 8)
            mut = bytearray(plain_raw)
            mut[bi] ^= (1 << bo)
            mut_str = bytes(mut).decode("latin-1")

            c1 = flatten_no_nonce(cipher.encrypt(plain_str))
            c2 = flatten_no_nonce(cipher.encrypt(mut_str))
            d, n = hamming(c1, c2)
            flips.append((d, n))
    finally:
        cipher.close()

    return hellinger_stats(flips)



def print_timing(t):
    print("\n  -- 1,2,3. Time / Latency / Throughput --")
    print(f"  {'size':>6} {'enc':>10} {'enc_p95':>10} {'dec':>10} {'dec_p95':>10} "
          f"{'lat(ms/KB)':>11} {'tp(KB/s)':>10}")
    for s, r in t.items():
        print(f"  {s:>6} {r['enc_mean']:>9.3f}ms {r['enc_p95']:>9.3f}ms "
              f"{r['dec_mean']:>9.3f}ms {r['dec_p95']:>9.3f}ms "
              f"{r['latency']:>10.2f} {r['throughput']:>10.2f}")

def print_cpu_mem(m):
    print("\n  -- 4. CPU / Memory --")
    print(f"  {'size':>6} {'CPU %':>8} {'RSS d KB':>10} {'peak KB':>11}")
    for s, r in m.items():
        print(f"  {s:>6} {r['cpu']:>7.2f}% {r['rss_kb']:>10.1f} {r['peak_kb']:>11.1f}")

def print_network(n):
    print("\n  -- 5. Network Usage --")
    print(f"  {'size':>6} {'sent B':>9} {'recv B':>9} {'expansion':>10} {'ok':>5}")
    for s, r in n.items():
        print(f"  {s:>6} {r['sent']:>9} {r['recv']:>9} "
              f"{r['expansion']:>9.2f}x {str(r['ok']):>5}")

def print_avalanche_per_cipher(av, label):
    print(f"\n  -- 6a. Avalanche per component cipher ({label}) --")
    print(f"  {'cipher':>10} {'mean %':>9} {'stdev':>8} {'range':>18} {'Hellinger':>11}")
    for name, r in av.items():
        rng = f"[{r['min']:.1f}, {r['max']:.1f}]"
        print(f"  {name:>10} {r['mean']:>8.2f}% {r['stdev']:>8.2f} "
              f"{rng:>18} {r['hellinger']:>11.4f}")

def print_avalanche_hybrid(av, label):
    print(f"\n  -- 6b. Avalanche HYBRID end-to-end ({label}) --")
    print(f"  mean avalanche  = {av['mean']:.2f}%   (ideal 50%)")
    print(f"  stdev           = {av['stdev']:.2f}")
    print(f"  range           = [{av['min']:.2f}%, {av['max']:.2f}%]")
    print(f"  Hellinger dist  = {av['hellinger']:.4f}  "
          f"(n_bits={av['n_bits']}, trials={av['trials']})")


def roundtrip(label, factory):
    print(f"\n[Round-trip] {label}")
    tests = ["Hello, world!", "A" * 100, "Unicode: 你好世界 — тест", "", "x" * 5000]
    all_ok = True
    for t in tests:
        c = factory()
        try:
            ok = (c.decrypt(c.encrypt(t)) == t)
            all_ok &= ok
            print(f"  len={len(t):>5}  {'OK' if ok else 'FAIL'}")
        finally:
            c.close()
    return all_ok


if __name__ == "__main__":
    SIZES = [100, 1000, 10000]

    for label, factory, av_comp, av_hyb_size in [
        ("Hybrid-A: ChaCha20 + HDHL + SPECK + SIMON",
         make_A, bench_avalanche_per_component_a, 4096),
        ("Hybrid-B: ChaCha20 + TTEA + SPECK + SIMON",
         make_B, bench_avalanche_per_component_b, 4096),
    ]:
        print("\n" + "=" * 78)
        print(label)
        print("=" * 78)
        rt = roundtrip(label, factory)
        print(f"  -> round-trip overall: {'PASS' if rt else 'FAIL'}")

        print_timing(bench_timing(factory, SIZES))
        print_cpu_mem(bench_cpu_mem(factory, SIZES))
        print_network(bench_network(factory, SIZES))

        # 6a: per-component avalanche
        print_avalanche_per_cipher(av_comp(), label)

        # 6b: hybrid end-to-end avalanche (whole-ciphertext)
        h = bench_avalanche_hybrid(factory, plain_size_bytes=av_hyb_size, trials=40)
        print_avalanche_hybrid(h, label)