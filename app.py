
import os
import json
import time
import base64
import random
import hashlib
import urllib.request
import tracemalloc

import psutil
from flask import Flask, request, render_template

from hybrid_a import ParallelHybridCipher as HybridA
from hybrid_b import ParallelHybridCipher as HybridB


application = Flask(__name__)

app = application

CPU_POWER_WATTS = 15
LAMBDA_SPLIT_URL = "https://tsrdxldqruy77mp57zaaw2f7vy0apdhb.lambda-url.us-east-1.on.aws/"


def compute_energy(time_ms: float, size_bytes: int) -> float:
    if size_bytes <= 0:
        return 0.0
    joules = CPU_POWER_WATTS * (time_ms / 1000.0)
    return (joules * 1000.0) / (size_bytes / 1024.0)


def avalanche_hybrid(hybrid, plaintext: str) -> float:
    if not plaintext:
        return 0.0
    pt_bytes = plaintext.encode()
    flipped = bytearray(pt_bytes)
    flipped[0] ^= 1
    try:
        pt_flipped = bytes(flipped).decode()
    except UnicodeDecodeError:
        return 0.0

    c1 = hybrid.encrypt(plaintext)
    c2 = hybrid.encrypt(pt_flipped)

    def flatten_no_nonce(ct):
        d = json.loads(ct.decode())
        parts = []
        for k in sorted(d):
            b = bytes.fromhex(d[k])
            if k == "chacha":
                b = b[12:]
            parts.append(b)
        return b"".join(parts)

    b1 = flatten_no_nonce(c1)
    b2 = flatten_no_nonce(c2)
    x1 = int.from_bytes(b1, "big")
    x2 = int.from_bytes(b2, "big")
    total_bits = max(len(b1), len(b2)) * 8
    if total_bits == 0:
        return 0.0
    return (bin(x1 ^ x2).count("1") / total_bits) * 100.0



def split_via_lambda(plaintext: str) -> list:
    """
    Send plaintext to AWS Lambda, get back 4 byte-string parts.
    The Lambda returns {"parts": [b64_p0, b64_p1, b64_p2, b64_p3]}.
    """
    body = json.dumps({"data": plaintext}).encode("utf-8")
    req = urllib.request.Request(
        LAMBDA_SPLIT_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    parts = [base64.b64decode(p) for p in payload["parts"]]
    if len(parts) != 4:
        raise ValueError(f"lambda returned {len(parts)} parts, expected 4")
    return parts


def encrypt_with_strategy(cipher, plaintext: str):
    """
    Returns (ciphertext_bytes, split_mode_str).
    """
    if LAMBDA_SPLIT_URL:
        try:
            parts = split_via_lambda(plaintext)
            return cipher.encrypt_with_parts(parts), "lambda"
        except Exception as e:
            # fall back to local split rather than break the demo
            print(f"[warn] lambda split failed ({e}); using local split")
            return cipher.encrypt(plaintext), "local-fallback"
    return cipher.encrypt(plaintext), "local"


@app.route("/")
def home():
    return render_template("home.html")


def _run_hybrid(variant: str):
    ctx = _blank_hybrid_context()
    if variant == "A":
        ctx.update({
            "page_title": "Hybrid-A",
            "page_sub": "ChaCha20 + HDHL + SPECK + SIMON (4-way CBC)",
            "intro_label": "Proposed hybrid",
            "description": "ChaCha20, HDHL, SPECK, and SIMON each encrypt a "
                           "quarter of your message in parallel. The split is "
                           "performed by AWS Lambda (or locally if Lambda URL "
                           "is not configured). Each block cipher runs in CBC "
                           "mode for ~50% end-to-end avalanche diffusion.",
            "specs": [
                ("ChaCha20", "256-bit · stream"),
                ("HDHL", "128-bit · 64-bit block"),
                ("SPECK / SIMON", "128-bit · 128-bit block"),
                ("Mode", "4-way CBC"),
                ("Split", "Lambda" if LAMBDA_SPLIT_URL else "Local"),
            ],
            "endpoint": "hybrid_a_route",
            "active": "hybrid_a",
        })
        cipher_cls = HybridA
        keys = (os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))
        parts_key = "hdhl_ciphertext"
        parts_field = "hdhl"
    else:
        ctx.update({
            "page_title": "Hybrid-B",
            "page_sub": "ChaCha20 + TTEA + SPECK + SIMON (4-way CBC)",
            "intro_label": "Baseline hybrid",
            "description": "Same 4-way CBC structure as Hybrid-A, but with "
                           "TTEA instead of HDHL as the third component. Split "
                           "performed by AWS Lambda (or locally).",
            "specs": [
                ("ChaCha20", "256-bit · stream"),
                ("TTEA", "128-bit · 128-bit block"),
                ("SPECK / SIMON", "128-bit · 128-bit block"),
                ("Mode", "4-way CBC"),
                ("Split", "Lambda" if LAMBDA_SPLIT_URL else "Local"),
            ],
            "endpoint": "hybrid_b_route",
            "active": "hybrid_b",
        })
        cipher_cls = HybridB
        keys = (os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))
        parts_key = "ttea_ciphertext"
        parts_field = "ttea"

    if request.method == "POST":
        seed = random.randint(1, 999999)
        random.seed(seed)

        start = time.perf_counter()
        chacha_key, hdhl_or_ttea_key, speck_key, simon_key = keys
        key_gen_time = (time.perf_counter() - start) * 1e3

        data = request.form.get("data", "")
        cipher = cipher_cls(chacha_key, hdhl_or_ttea_key, speck_key, simon_key)

        try:
            # ---- split + encrypt ----
            start_split = time.perf_counter()
            ciphertext, split_mode = encrypt_with_strategy(cipher, data)
            total_enc_time = (time.perf_counter() - start_split) * 1e3

            # ---- trace memory in a second pass (single pass for accuracy) ----
            tracemalloc.start()
            start = time.perf_counter()
            _ = cipher.encrypt(data)  # warm only; real timed call above
            enc_time = (time.perf_counter() - start) * 1e3
            mem_usage = tracemalloc.get_traced_memory()[1] / 1024
            tracemalloc.stop()

            parts = json.loads(ciphertext.decode())

            start = time.perf_counter()
            decrypted = cipher.decrypt(ciphertext)
            dec_time = (time.perf_counter() - start) * 1e3

            cpu_usage = psutil.cpu_percent(interval=0.5)
            size_bytes = max(len(data.encode()), 1)
            latency = total_enc_time / (size_bytes / 1024)
            energy = compute_energy(total_enc_time, size_bytes)
            aval = avalanche_hybrid(cipher, data)
            nonce = hashlib.sha256(ciphertext).hexdigest()[:24]
            throughput = (
                round(size_bytes / (total_enc_time * 1e-3), 2)
                if total_enc_time else 0
            )

            ctx.update({
                "data": data,
                "chacha_ciphertext": parts["chacha"],
                parts_key: parts[parts_field],
                "speck_ciphertext": parts["speck"],
                "simon_ciphertext": parts["simon"],
                "decrypted_data": decrypted,
                "key_gen_time": round(key_gen_time, 3),
                "enc_time": round(total_enc_time, 3),
                "dec_time": round(dec_time, 3),
                "throughput": throughput,
                "total_cpu": cpu_usage,
                "memory_usage": round(mem_usage, 1),
                "latency": round(latency, 3),
                "energy": round(energy, 3),
                "avalanche": round(aval, 2),
                "seed": seed,
                "nonce": nonce,
                "ciphertext_json": ciphertext.decode(),
                "ciphertext_len": len(ciphertext),
                "split_mode": split_mode,
            })
        finally:
            cipher.close()

    return render_template("engine_hybrid.html", **ctx)


@app.route("/hybrid_a", methods=["GET", "POST"])
def hybrid_a_route():
    return _run_hybrid("A")


@app.route("/hybrid_b", methods=["GET", "POST"])
def hybrid_b_route():
    return _run_hybrid("B")


def _blank_hybrid_context() -> dict:
    return {
        "data": "",
        "chacha_ciphertext": "", "hdhl_ciphertext": "", "ttea_ciphertext": "",
        "speck_ciphertext": "", "simon_ciphertext": "",
        "decrypted_data": "",
        "key_gen_time": "", "enc_time": "", "dec_time": "",
        "throughput": "", "total_cpu": "", "memory_usage": "",
        "latency": "", "energy": "", "avalanche": "",
        "seed": "", "nonce": "",
        "ciphertext_json": "", "ciphertext_len": "",
        "split_mode": "",
    }


if __name__ == "__main__":
    if LAMBDA_SPLIT_URL:
        print(f"[info] Splitting via Lambda: {LAMBDA_SPLIT_URL}")
    else:
        print("[info] LAMBDA_SPLIT_URL not set — using local splitting")
    app.run(debug=True, host="0.0.0.0", port=5000)
