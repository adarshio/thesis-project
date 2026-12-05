
import os
import json
import math
from concurrent.futures import ThreadPoolExecutor

from hybrid_a import (
    ChaCha20Part, SPECKPart, SIMONPart, CBCBlockCipher,
)
from TTEA import TTEA


class TTEAPart(CBCBlockCipher):
    BLOCK = 16

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("TTEA key must be 16 bytes")
        self.t = TTEA(key)

    def _enc_block(self, b):
        return self.t.encrypt_block(b)

    def _dec_block(self, b):
        return self.t.decrypt_block(b)


class ParallelHybridCipher:
    def __init__(self, chacha_key, ttea_key, speck_key, simon_key):
        self.chacha = ChaCha20Part(chacha_key)
        self.ttea   = TTEAPart(ttea_key)
        self.speck  = SPECKPart(speck_key)
        self.simon  = SIMONPart(simon_key)
        self._pool  = ThreadPoolExecutor(max_workers=4)

    @staticmethod
    def _split(data: bytes, n: int = 4):
        if not data:
            return [b""] * n
        size = math.ceil(len(data) / n)
        return [data[i * size:(i + 1) * size] for i in range(n)]

    def encrypt(self, plaintext: str) -> bytes:
        parts = self._split(plaintext.encode(), 4)
        return self._encrypt_parts(parts)

    def encrypt_with_parts(self, parts) -> bytes:
        if not isinstance(parts, (list, tuple)) or len(parts) != 4:
            raise ValueError("parts must be a list of 4 byte strings")
        parts = [p if isinstance(p, (bytes, bytearray)) else bytes.fromhex(p)
                 for p in parts]
        return self._encrypt_parts(parts)

    def _encrypt_parts(self, parts) -> bytes:
        p1, p2, p3, p4 = parts
        futs = {
            "chacha": self._pool.submit(self.chacha.encrypt, p1),
            "ttea":   self._pool.submit(self.ttea.encrypt,   p2),
            "speck":  self._pool.submit(self.speck.encrypt,  p3),
            "simon":  self._pool.submit(self.simon.encrypt,  p4),
        }
        res = {k: f.result() for k, f in futs.items()}
        return json.dumps({k: v.hex() for k, v in res.items()}).encode()

    def decrypt(self, ciphertext: bytes) -> str:
        d = json.loads(ciphertext.decode())
        cb = {k: bytes.fromhex(v) for k, v in d.items()}
        futs = {
            "chacha": self._pool.submit(self.chacha.decrypt, cb["chacha"]),
            "ttea":   self._pool.submit(self.ttea.decrypt,   cb["ttea"]),
            "speck":  self._pool.submit(self.speck.decrypt,  cb["speck"]),
            "simon":  self._pool.submit(self.simon.decrypt,  cb["simon"]),
        }
        res = {k: f.result() for k, f in futs.items()}
        return (res["chacha"] + res["ttea"] + res["speck"] + res["simon"]).decode()

    def close(self):
        self._pool.shutdown(wait=True)


if __name__ == "__main__":
    c = ParallelHybridCipher(
        os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16),
    )
    t = "Hybrid-B: ChaCha20 + TTEA + SPECK + SIMON (all CBC)"
    ct = c.encrypt(t)
    pt = c.decrypt(ct)
    print("plaintext :", t)
    print("decrypted :", pt)
    assert pt == t

    parts = c._split(t.encode(), 4)
    ct2 = c.encrypt_with_parts(parts)
    pt2 = c.decrypt(ct2)
    print("parts mode:", pt2)
    assert pt2 == t
    print("PASS")
    c.close()