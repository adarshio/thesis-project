


# collect_metrics.py
"""
Collect all 7 metric groups for SecureText hybrids (Hybrid-A, Hybrid-B only).

Outputs:
  results/metrics.csv
  results/metrics_report.txt
"""
import os
import sys
import json
import math
import time
import socket
import argparse
import statistics
import threading
import tracemalloc
import traceback
from datetime import datetime

import psutil

from hybrid_a import ParallelHybridCipher as HybridA
from hybrid_b import ParallelHybridCipher as HybridB
from hdhl  import HDHL
from TTEA  import TTEA
from speck import SpeckCipher
from simon import SimonCipher
from Crypto.Cipher import ChaCha20





# ============================================================
# Simulated IoT sensor payloads
# ============================================================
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

# ============================================================
# Factories
# ============================================================
def make_hybrid_a():
    return HybridA(os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))

def make_hybrid_b():
    return HybridB(os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))


CONFIGS = [
    ("Hybrid-A  (ChaCha20+HDHL+SPECK+SIMON)", make_hybrid_a),
    ("Hybrid-B  (ChaCha20+TTEA+SPECK+SIMON)", make_hybrid_b),
]


# ============================================================
# Helpers
# ============================================================
def log(msg):
    print(msg, file=sys.stderr, flush=True)


def bit_hamming(a: bytes, b: bytes):
    if len(a) < len(b):
        a = a + b"\x00" * (len(b) - len(a))
    elif len(b) < len(a):
        b = b + b"\x00" * (len(a) - len(b))
    x = int.from_bytes(a, "big") ^ int.from_bytes(b, "big")
    return bin(x).count("1"), max(len(a), len(b)) * 8


def binom_pmf_stable(k, n, p=0.5):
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


def hellinger_from_flips(flips):
    if not flips:
        return 0.0
    n_rep = flips[0][1]
    emp = {}
    for d, _ in flips:
        emp[d] = emp.get(d, 0) + 1
    total = len(flips)
    s = 0.0
    for k, v in emp.items():
        s += (math.sqrt(v / total) - math.sqrt(binom_pmf_stable(k, n_rep, 0.5))) ** 2
    return min(1.0, math.sqrt(s / 2.0)) if s > 0 else 0.0


def flatten_hybrid_no_nonce(ct: bytes, nonce_len: int = 12) -> bytes:
    d = json.loads(ct.decode())
    parts = []
    for k in sorted(d):
        b = bytes.fromhex(d[k])
        if k == "chacha":
            b = b[nonce_len:]
        parts.append(b)
    return b"".join(parts)



def safe_close(c):
    try:
        c.close()
    except Exception:
        pass


# ============================================================
# Benchmarks
# ============================================================
def bench_timing(factory, sizes, n_iter, warmup=2):
    out = {}
    for size in sizes:
        text = generate_sensor_payload(size)
        c = factory()
        try:
            for _ in range(warmup):
                c.decrypt(c.encrypt(text))
            enc, dec = [], []
            for _ in range(n_iter):
                t0 = time.perf_counter(); ct = c.encrypt(text); t1 = time.perf_counter()
                c.decrypt(ct); t2 = time.perf_counter()
                enc.append((t1 - t0) * 1e3)
                dec.append((t2 - t1) * 1e3)
            em = statistics.mean(enc)
            dm = statistics.mean(dec)
            kb = max(size, 1) / 1024.0
            out[size] = {
                "enc_mean_ms": em,
                "enc_p95_ms":  statistics.quantiles(enc, n=20)[-1] if len(enc) >= 20 else max(enc),
                "enc_stdev_ms": statistics.pstdev(enc),
                "dec_mean_ms": dm,
                "dec_p95_ms":  statistics.quantiles(dec, n=20)[-1] if len(dec) >= 20 else max(dec),
                "latency_ms_per_kb": em / kb,
                "throughput_kb_per_s": kb / (em / 1e3),
            }
        finally:
            safe_close(c)
    return out


def bench_cpu_mem(factory, sizes, n_iter=8):
    proc = psutil.Process(os.getpid())
    out = {}
    for size in sizes:
        text = generate_sensor_payload(size)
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
                "cpu_pct":     (used / elapsed) * 100.0 if elapsed else 0.0,
                "rss_delta_kb": rss1 - rss0,
                "peak_kb":     peak,
            }
        finally:
            safe_close(c)
    return out


def bench_network(factory, sizes):
    out = {}
    for size in sizes:
        text = generate_sensor_payload(size)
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
                "sent_bytes": sent,
                "recv_bytes": len(recv),
                "expansion_ratio": sent / max(len(text.encode()), 1),
                "echo_ok": got["ok"],
            }
        finally:
            safe_close(c)
    return out


def bench_avalanche_hybrid(factory, trials, plain_size=4096):
    plain_str = generate_sensor_payload(plain_size)
    plain_raw = plain_str.encode("ascii")
    c = factory()
    try:
        flips = []
        for i in range(trials):
            # Flip one of the 7 low bits of a byte (keeps the text ASCII, so the
            # flipped plaintext has the same length), with flip positions spread
            # evenly across the WHOLE payload so all four segments are tested.
            bi = (i * len(plain_raw)) // trials
            bo = i % 7
            m = bytearray(plain_raw); m[bi] ^= (1 << bo)
            ms = bytes(m).decode("ascii")
            c1 = flatten_hybrid_no_nonce(c.encrypt(plain_str))
            c2 = flatten_hybrid_no_nonce(c.encrypt(ms))
            d, n = bit_hamming(c1, c2)
            flips.append((d, n))
    finally:
        safe_close(c)

    pcts = [(d / n) * 100.0 for d, n in flips]
    return {
        "mean_pct":  statistics.mean(pcts),
        "stdev_pct": statistics.pstdev(pcts),
        "min_pct":   min(pcts),
        "max_pct":   max(pcts),
        "hellinger": hellinger_from_flips(flips),
        "n_bits":    flips[0][1],
        "trials":    trials,
    }


def bench_avalanche_component(encrypt_fn, plain: bytes, trials, strip_nonce: int = 0):
    flips = []
    for i in range(trials):
        bit = (i * 7 + 3) % (len(plain) * 8)
        bi, bo = divmod(bit, 8)
        m = bytearray(plain); m[bi] ^= (1 << bo)
        c1 = encrypt_fn(plain)
        c2 = encrypt_fn(bytes(m))
        if strip_nonce:
            c1, c2 = c1[strip_nonce:], c2[strip_nonce:]
        d, n = bit_hamming(c1, c2)
        flips.append((d, n))
    pcts = [(d / n) * 100.0 for d, n in flips]
    return {
        "mean_pct":  statistics.mean(pcts),
        "stdev_pct": statistics.pstdev(pcts),
        "min_pct":   min(pcts),
        "max_pct":   max(pcts),
        "hellinger": hellinger_from_flips(flips),
        "n_bits":    flips[0][1],
        "trials":    trials,
    }


def bench_avalanche_components(trials):
    plain = generate_sensor_payload(360).encode("ascii")
    results = {}

    # ChaCha20
    chacha_key = os.urandom(32)
    def chacha_enc(pt):
        nonce = os.urandom(12)
        return nonce + ChaCha20.new(key=chacha_key, nonce=nonce).encrypt(pt)
    results["ChaCha20"] = bench_avalanche_component(chacha_enc, plain, trials, strip_nonce=12)

    # SPECK
    speck = SpeckCipher(int.from_bytes(os.urandom(16), "big"))
    def speck_enc(pt):
        n = 16 - (len(pt) % 16)
        padded = pt + bytes([n]) * n
        return b"".join(
            speck.encrypt(int.from_bytes(padded[i:i+16], "big")).to_bytes(16, "big")
            for i in range(0, len(padded), 16)
        )
    results["SPECK"] = bench_avalanche_component(speck_enc, plain, trials)

    # SIMON
    simon = SimonCipher(int.from_bytes(os.urandom(16), "big"))
    def simon_enc(pt):
        n = 16 - (len(pt) % 16)
        padded = pt + bytes([n]) * n
        return b"".join(
            simon.encrypt(int.from_bytes(padded[i:i+16], "big")).to_bytes(16, "big")
            for i in range(0, len(padded), 16)
        )
    results["SIMON"] = bench_avalanche_component(simon_enc, plain, trials)

    # HDHL raw
    h = HDHL(os.urandom(16))
    results["HDHL"] = bench_avalanche_component(h.encrypt, plain, trials)

    # TTEA raw
    t = TTEA(os.urandom(16))
    results["TTEA"] = bench_avalanche_component(t.encrypt, plain, trials)

    return results


# ============================================================
# Master runner — with per-phase error handling
# ============================================================
def run_all(sizes, trials, iters, hybrid_size):
    report = {}
    for label, factory in CONFIGS:
        log(f"\n>>> {label}")
        cfg = {}

        try:
            log("     [1-3] timing / latency / throughput ...")
            cfg["timing"] = bench_timing(factory, sizes, n_iter=iters)
            log(f"         OK ({len(cfg['timing'])} sizes)")
        except Exception:
            log("         FAILED:")
            traceback.print_exc()
            cfg["timing"] = {}

        try:
            log("     [4]   cpu / memory ...")
            cfg["cpu_mem"] = bench_cpu_mem(factory, sizes, n_iter=8)
            log(f"         OK ({len(cfg['cpu_mem'])} sizes)")
        except Exception:
            log("         FAILED:")
            traceback.print_exc()
            cfg["cpu_mem"] = {}

        try:
            cfg["network"] = bench_network(factory, sizes)
        except Exception:
            log("         FAILED:")
            traceback.print_exc()
            cfg["network"] = {}

        try:
            log("     [5-6] hybrid avalanche / diffusion ...")
            cfg["avalanche_hybrid"] = bench_avalanche_hybrid(
                factory, trials, plain_size=hybrid_size,
            )
            log("         OK")
        except Exception:
            log("         FAILED:")
            traceback.print_exc()
            cfg["avalanche_hybrid"] = None

        report[label] = cfg

    try:
        per_comp = bench_avalanche_components(trials)
    except Exception:
        log("    FAILED:")
        traceback.print_exc()
        per_comp = {}

    return report, per_comp


# ============================================================
# Writers
# ============================================================
def write_csv(report, per_comp, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("metric_group,config,size_or_cipher,key,value,unit\n")
        for label, cfg in report.items():
            for size, r in cfg.get("timing", {}).items():
                for k, unit in [
                    ("enc_mean_ms", "ms"), ("enc_p95_ms", "ms"),
                    ("enc_stdev_ms", "ms"), ("dec_mean_ms", "ms"),
                    ("dec_p95_ms", "ms"), ("latency_ms_per_kb", "ms/KB"),
                    ("throughput_kb_per_s", "KB/s"),
                ]:
                    f.write(f"timing,{label},{size},{k},{r[k]:.4f},{unit}\n")
            for size, r in cfg.get("cpu_mem", {}).items():
                for k, unit in [("cpu_pct", "%"), ("rss_delta_kb", "KB"), ("peak_kb", "KB")]:
                    f.write(f"cpu_mem,{label},{size},{k},{r[k]:.4f},{unit}\n")
            for size, r in cfg.get("network", {}).items():
                for k, unit in [("sent_bytes", "B"), ("recv_bytes", "B"), ("expansion_ratio", "x")]:
                    f.write(f"network,{label},{size},{k},{r[k]:.4f},{unit}\n")
                f.write(f"network,{label},{size},echo_ok,{1 if r['echo_ok'] else 0},bool\n")
            if cfg.get("avalanche_hybrid"):
                for k, unit in [
                    ("mean_pct", "%"), ("stdev_pct", "%"),
                    ("min_pct", "%"), ("max_pct", "%"), ("hellinger", "0-1"),
                ]:
                    f.write(f"avalanche_hybrid,{label},- ,{k},"
                            f"{cfg['avalanche_hybrid'][k]:.4f},{unit}\n")
        for cipher_name, r in per_comp.items():
            for k, unit in [
                ("mean_pct", "%"), ("stdev_pct", "%"),
                ("min_pct", "%"), ("max_pct", "%"), ("hellinger", "0-1"),
            ]:
                f.write(f"avalanche_component,-,{cipher_name},{k},{r[k]:.4f},{unit}\n")


def write_report(report, per_comp, path, sizes, trials):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        def w(s=""):
            f.write(s + "\n")

        w("=" * 82)
        w("SecureText — Full Metrics Report")
        w(f"Generated: {datetime.now().isoformat(timespec='seconds')}")
        w(f"Payload sizes: {sizes} B (simulated IoT sensor CSV, seed={SENSOR_SEED})")
        w("=" * 82)

        for label, cfg in report.items():
            w("\n" + "=" * 82)
            w(label)
            w("=" * 82)

            if cfg.get("timing"):
                w("\n[1,2,3] Encryption / Decryption Time, Latency, Throughput")
                w(f"  {'size':>6} {'enc(ms)':>9} {'p95':>9} {'dec(ms)':>9} {'p95':>9} "
                  f"{'lat(ms/KB)':>11} {'tp(KB/s)':>10}")
                for s, r in cfg["timing"].items():
                    w(f"  {s:>6} {r['enc_mean_ms']:>8.3f} {r['enc_p95_ms']:>8.3f} "
                      f"{r['dec_mean_ms']:>8.3f} {r['dec_p95_ms']:>8.3f} "
                      f"{r['latency_ms_per_kb']:>10.3f} "
                      f"{r['throughput_kb_per_s']:>9.2f}")

            if cfg.get("cpu_mem"):
                w("\n[4] CPU / Memory")
                w(f"  {'size':>6} {'CPU(%)':>9} {'RSS_d(KB)':>12} {'peak(KB)':>12}")
                for s, r in cfg["cpu_mem"].items():
                    w(f"  {s:>6} {r['cpu_pct']:>8.2f} {r['rss_delta_kb']:>11.1f} "
                      f"{r['peak_kb']:>11.1f}")

            if cfg.get("avalanche_hybrid"):
                av = cfg["avalanche_hybrid"]
                w(f"\n[5,6] Hybrid end-to-end avalanche / diffusion "
                  f"(n={av['n_bits']} bits)")
                w(f"  mean       : {av['mean_pct']:.2f}%")
                w(f"  stdev      : {av['stdev_pct']:.2f}%")
                w(f"  range      : [{av['min_pct']:.2f}%, {av['max_pct']:.2f}%]")
                w(f"  Hellinger  : {av['hellinger']:.4f}")



# ============================================================
# CLI
# ============================================================
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 10000])
    ap.add_argument("--trials", type=int, default=40)
    ap.add_argument("--iters", type=int, default=15)
    ap.add_argument("--hybrid-size", type=int, default=4096)
    ap.add_argument("--outdir", default="results")
    args = ap.parse_args()

    log("=" * 82)
    log("SecureText — metrics collection")
    log(f"sizes={args.sizes}")
    log("=" * 82)

    try:
        report, per_comp = run_all(
            args.sizes, args.trials, args.iters, args.hybrid_size,
        )
    except Exception:
        log("FATAL during run_all:")
        traceback.print_exc()
        report, per_comp = {}, {}

    csv_path    = os.path.join(args.outdir, "metrics.csv")
    report_path = os.path.join(args.outdir, "metrics_report.txt")

    try:
        write_csv(report, per_comp, csv_path)
        log(f"CSV written: {csv_path}")
    except Exception:
        log("CSV write failed:")
        traceback.print_exc()

    try:
        write_report(report, per_comp, report_path, args.sizes, args.trials)
        log(f"Report written: {report_path}")
    except Exception:
        log("Report write failed:")
        traceback.print_exc()

    log("\nDONE")


if __name__ == "__main__":
    main()