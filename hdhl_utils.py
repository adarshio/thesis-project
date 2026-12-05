
# hdhl_utils.py
import os
import json
import math
import time
import random
from concurrent.futures import ThreadPoolExecutor
from speck import SpeckCipher
from simon import SimonCipher
from hdhl import HDHL

SIMULATE_LATENCY = os.environ.get("SIMULATE_LATENCY", "0") == "1"

def _maybe_sleep():
    if SIMULATE_LATENCY:
        time.sleep(random.uniform(0.005, 0.010))


class HDHLCipher:
    BLOCK_BYTES = 8

    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("HDHL key must be 16 bytes")
        self.hdhl = HDHL(key)

    def encrypt(self, plaintext: bytes) -> bytes:
        return self.hdhl.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.hdhl.decrypt(ciphertext)


class SPECKCipher:
    BLOCK_BYTES = 16

    def __init__(self, key):
        self.key_int = int.from_bytes(key, "big")
        self.speck = SpeckCipher(self.key_int, key_size=128, block_size=128)

    def _encrypt_block(self, block: bytes) -> bytes:
        ct_int = self.speck.encrypt(int.from_bytes(block, "big"))
        return ct_int.to_bytes(self.BLOCK_BYTES, "big")

    def _decrypt_block(self, block: bytes) -> bytes:
        pt_int = self.speck.decrypt(int.from_bytes(block, "big"))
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
            raise ValueError("Invalid PKCS#7 padding in SPECK")  # FIX: strict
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
        ct_int = self.simon.encrypt(int.from_bytes(block, "big"))
        return ct_int.to_bytes(self.BLOCK_BYTES, "big")

    def _decrypt_block(self, block: bytes) -> bytes:
        pt_int = self.simon.decrypt(int.from_bytes(block, "big"))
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
            raise ValueError("Invalid PKCS#7 padding in SIMON")  # FIX: strict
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
    def __init__(self, hdhl_key, speck_key, simon_key):
        self.hdhl  = HDHLCipher(hdhl_key)
        self.speck = SPECKCipher(speck_key)
        self.simon = SIMONCipher(simon_key)
        self._pool = ThreadPoolExecutor(max_workers=3)  # OPT: hoisted

    def split_text(self, text: str):
        n = len(text)
        part = math.ceil(n / 3) if n else 0
        return text[:part], text[part:2 * part], text[2 * part:]

    def encrypt(self, plaintext: str) -> bytes:
        p1, p2, p3 = self.split_text(plaintext)
        p1b, p2b, p3b = p1.encode(), p2.encode(), p3.encode()

        futures = {
            "hdhl":  self._pool.submit(self.hdhl.encrypt,  p1b),
            "speck": self._pool.submit(self.speck.encrypt, p2b),
            "simon": self._pool.submit(self.simon.encrypt, p3b),
        }
        results = {k: f.result() for k, f in futures.items()}
        return json.dumps({k: v.hex() for k, v in results.items()}).encode()

    def decrypt(self, ciphertext: bytes) -> str:
        data = json.loads(ciphertext.decode())
        cb = {k: bytes.fromhex(v) for k, v in data.items()}

        futures = {
            "hdhl":  self._pool.submit(self.hdhl.decrypt,  cb["hdhl"]),
            "speck": self._pool.submit(self.speck.decrypt, cb["speck"]),
            "simon": self._pool.submit(self.simon.decrypt, cb["simon"]),
        }
        results = {k: f.result() for k, f in futures.items()}
        # FIX: strict decode
        return (results["hdhl"] + results["speck"] + results["simon"]).decode()

    def close(self):
        self._pool.shutdown(wait=True)


if __name__ == "__main__":
    hdhl_key  = b"1234567890abcdef"
    speck_key = b"abcdef1234567890"
    simon_key = b"fedcba0987654321"

    cipher = ParallelHybridCipher(hdhl_key, speck_key, simon_key)
    print("=" * 60)
    print("Parallel Hybrid Cipher: HDHL + SPECK + SIMON")
    print("=" * 60)

    plaintext = input("Enter text to encrypt: ")
    ciphertext = cipher.encrypt(plaintext)
    print("\nEncrypted ciphertext:\n", ciphertext.decode())

    decrypted_text = cipher.decrypt(ciphertext)
    print("\nDecrypted text:\n", decrypted_text)

    print("\nEncryption/Decryption Test:")
    if decrypted_text == plaintext:
        print("PASS: Original text recovered successfully.")
    else:
        print("FAIL: Decrypted text differs from original.")
    cipher.close()