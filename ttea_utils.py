

# ttea_utils.py

import os
import json
import math
import struct
from concurrent.futures import ThreadPoolExecutor
from speck import SpeckCipher
from simon import SimonCipher


MASK128 = (1 << 128) - 1
MASK64 = (1 << 64) - 1
DELTA = 0x9E3779B9


def _rotl(x, n, bits=128):
    n %= bits
    return ((x << n) | (x >> (bits - n))) & ((1 << bits) - 1)


class TTEA:
    ROUNDS = 20

    def __init__(self, key: bytes):
        if len(key) not in (16, 32):
            raise ValueError("Key must be 16 or 32 bytes")
        self.key = key
        self.round_keys = self._key_schedule(key)
        # Precomputed 64-bit halves (done once, not per block)
        self.kA = [k0 & MASK64 for k0, _ in self.round_keys]
        self.kB = [k1 & MASK64 for _, k1 in self.round_keys]

    def _key_schedule(self, key: bytes):
        if len(key) == 16:
            k = int.from_bytes(key + key, "big")
        else:
            k = int.from_bytes(key, "big")

        k0 = (k >> 128) & MASK128
        k1 = k & MASK128

        schedule = []
        for r in range(self.ROUNDS):
            k0 = (k0 + DELTA) & MASK128
            k1 = (k1 + (DELTA ^ r)) & MASK128
            k0 = _rotl(k0, 7)
            k1 = _rotl(k1, 11)
            schedule.append((k0, k1))
        return schedule

    # ---- fast core: works on two 64-bit ints, no swaps, two rounds per loop ----
    def _enc_words(self, v0, v1):
        M = MASK64
        kA = self.kA
        kB = self.kB
        for r in range(0, 20, 2):
            v0 = (v0 + (((v1 << 4) ^ (v1 >> 5)) + v1)) & M
            v0 ^= kA[r]
            v1 = (v1 + (((v0 << 4) ^ (v0 >> 5)) + v0)) & M
            v1 ^= kB[r]
            # next round with roles swapped (replaces the explicit swap)
            v1 = (v1 + (((v0 << 4) ^ (v0 >> 5)) + v0)) & M
            v1 ^= kA[r + 1]
            v0 = (v0 + (((v1 << 4) ^ (v1 >> 5)) + v1)) & M
            v0 ^= kB[r + 1]
        return v0, v1

    def _dec_words(self, v0, v1):
        M = MASK64
        kA = self.kA
        kB = self.kB
        for r in range(18, -1, -2):
            v0 ^= kB[r + 1]
            v0 = (v0 - (((v1 << 4) ^ (v1 >> 5)) + v1)) & M
            v1 ^= kA[r + 1]
            v1 = (v1 - (((v0 << 4) ^ (v0 >> 5)) + v0)) & M
            v1 ^= kB[r]
            v1 = (v1 - (((v0 << 4) ^ (v0 >> 5)) + v0)) & M
            v0 ^= kA[r]
            v0 = (v0 - (((v1 << 4) ^ (v1 >> 5)) + v1)) & M
        return v0, v1

    # ---- single-block API kept for compatibility ----
    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("TTEA block must be 16 bytes")
        v0, v1 = struct.unpack(">QQ", block)
        return struct.pack(">QQ", *self._enc_words(v0, v1))

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("TTEA block must be 16 bytes")
        v0, v1 = struct.unpack(">QQ", block)
        return struct.pack(">QQ", *self._dec_words(v0, v1))

    @staticmethod
    def _pad(data: bytes) -> bytes:
        n = 16 - (len(data) % 16)
        return data + bytes([n]) * n

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        if not data:
            return b""
        n = data[-1]
        if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
            return data
        return data[:-n]

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = self._pad(plaintext)
        words = struct.unpack(">%dQ" % (len(padded) // 8), padded)
        enc = self._enc_words
        out = []
        for i in range(0, len(words), 2):
            a, b = enc(words[i], words[i + 1])
            out.append(a)
            out.append(b)
        return struct.pack(">%dQ" % len(out), *out)

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % 16 != 0:
            raise ValueError("TTEA ciphertext length must be multiple of 16")
        words = struct.unpack(">%dQ" % (len(ciphertext) // 8), ciphertext)
        dec = self._dec_words
        out = []
        for i in range(0, len(words), 2):
            a, b = dec(words[i], words[i + 1])
            out.append(a)
            out.append(b)
        padded = struct.pack(">%dQ" % len(out), *out)
        return self._unpad(padded)


class TTEACipher:
    BLOCK_BYTES = 16

    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("TTEA key must be 16 bytes long.")
        self.ttea = TTEA(key)

    def encrypt(self, plaintext: bytes) -> bytes:
        return self.ttea.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.ttea.decrypt(ciphertext)


class SPECKCipher:
    BLOCK_BYTES = 16

    def __init__(self, key):
        self.key_int = int.from_bytes(key, "big")
        self.speck = SpeckCipher(self.key_int, key_size=128, block_size=128)

    def _encrypt_block(self, block: bytes) -> bytes:
        pt_int = int.from_bytes(block, "big")
        ct_int = self.speck.encrypt(pt_int)
        return ct_int.to_bytes(self.BLOCK_BYTES, "big")

    def _decrypt_block(self, block: bytes) -> bytes:
        ct_int = int.from_bytes(block, "big")
        pt_int = self.speck.decrypt(ct_int)
        return pt_int.to_bytes(self.BLOCK_BYTES, "big")

    @staticmethod
    def _pad(data: bytes) -> bytes:
        n = 16 - (len(data) % 16)
        return data + bytes([n]) * n

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        if not data:
            return b""
        n = data[-1]
        if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
            return data
        return data[:-n]

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = self._pad(plaintext)
        return b"".join(
            self._encrypt_block(padded[i:i + 16])
            for i in range(0, len(padded), 16)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % 16 != 0:
            raise ValueError("SPECK ciphertext length must be multiple of 16")
        padded = b"".join(
            self._decrypt_block(ciphertext[i:i + 16])
            for i in range(0, len(ciphertext), 16)
        )
        return self._unpad(padded)


class SIMONCipher:
    BLOCK_BYTES = 16

    def __init__(self, key):
        self.key_int = int.from_bytes(key, "big")
        self.simon = SimonCipher(self.key_int, key_size=128, block_size=128)

    def _encrypt_block(self, block: bytes) -> bytes:
        pt_int = int.from_bytes(block, "big")
        ct_int = self.simon.encrypt(pt_int)
        return ct_int.to_bytes(self.BLOCK_BYTES, "big")

    def _decrypt_block(self, block: bytes) -> bytes:
        ct_int = int.from_bytes(block, "big")
        pt_int = self.simon.decrypt(ct_int)
        return pt_int.to_bytes(self.BLOCK_BYTES, "big")

    @staticmethod
    def _pad(data: bytes) -> bytes:
        n = 16 - (len(data) % 16)
        return data + bytes([n]) * n

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        if not data:
            return b""
        n = data[-1]
        if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
            return data
        return data[:-n]

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = self._pad(plaintext)
        return b"".join(
            self._encrypt_block(padded[i:i + 16])
            for i in range(0, len(padded), 16)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % 16 != 0:
            raise ValueError("SIMON ciphertext length must be multiple of 16")
        padded = b"".join(
            self._decrypt_block(ciphertext[i:i + 16])
            for i in range(0, len(ciphertext), 16)
        )
        return self._unpad(padded)


class ParallelHybridCipher:
    def __init__(self, ttea_key, speck_key, simon_key):
        self.ttea = TTEACipher(ttea_key)
        self.speck = SPECKCipher(speck_key)
        self.simon = SIMONCipher(simon_key)

    def split_text(self, text: str):
        n = len(text)
        part = math.ceil(n / 3)
        return (
            text[:part],
            text[part:2 * part],
            text[2 * part:]
        )

    def encrypt(self, plaintext: str):
        p1, p2, p3 = self.split_text(plaintext)
        p1b, p2b, p3b = p1.encode(), p2.encode(), p3.encode()

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {
                "ttea":  executor.submit(self.ttea.encrypt, p1b),
                "speck": executor.submit(self.speck.encrypt, p2b),
                "simon": executor.submit(self.simon.encrypt, p3b),
            }
            results = {k: f.result() for k, f in futures.items()}

        return json.dumps({k: v.hex() for k, v in results.items()}).encode()

    def decrypt(self, ciphertext: bytes):
        data = json.loads(ciphertext.decode())
        cb = {k: bytes.fromhex(v) for k, v in data.items()}

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {
                "ttea":  executor.submit(self.ttea.decrypt, cb["ttea"]),
                "speck": executor.submit(self.speck.decrypt, cb["speck"]),
                "simon": executor.submit(self.simon.decrypt, cb["simon"]),
            }
            results = {k: f.result() for k, f in futures.items()}

        return (results["ttea"] + results["speck"] + results["simon"]).decode(errors="ignore")


if __name__ == "__main__":
    import time

    key = bytes(range(16))
    t = TTEA(key)

    # Round trip, including empty and multi-block inputs
    for msg in [b"", b"Hello", bytes(range(256)), os.urandom(5000)]:
        assert t.decrypt(t.encrypt(msg)) == msg
    print("Round-trip: PASS")

    # Known-answer check: compare against the ORIGINAL block function
    def original_encrypt_block(tt, block):
        v0 = int.from_bytes(block[:8], "big")
        v1 = int.from_bytes(block[8:], "big")
        m = (1 << 64) - 1
        for r in range(tt.ROUNDS):
            k0, k1 = tt.round_keys[r]
            kA, kB = k0 & m, k1 & m
            v0 = (v0 + (((v1 << 4) ^ (v1 >> 5)) + v1)) & m
            v0 ^= kA
            v1 = (v1 + (((v0 << 4) ^ (v0 >> 5)) + v0)) & m
            v1 ^= kB
            v0, v1 = v1, v0
        return v0.to_bytes(8, "big") + v1.to_bytes(8, "big")

    for _ in range(1000):
        b = os.urandom(16)
        assert t.encrypt_block(b) == original_encrypt_block(t, b)
    print("Matches original ciphertext: PASS")

    data = os.urandom(5000)
    s = time.perf_counter()
    for _ in range(50):
        t.decrypt(t.encrypt(data))
    print("Avg enc+dec for 5000 B: %.2f ms" % ((time.perf_counter() - s) / 50 * 1000))