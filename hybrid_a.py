
import os
import json
import math
from concurrent.futures import ThreadPoolExecutor
from Crypto.Cipher import ChaCha20

from speck import SpeckCipher
from simon import SimonCipher
from hdhl  import HDHL


class ChaCha20Part:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("ChaCha20 key must be 32 bytes")
        self.key = key

    def encrypt(self, pt: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + ChaCha20.new(key=self.key, nonce=nonce).encrypt(pt)

    def decrypt(self, ct: bytes) -> bytes:
        nonce, body = ct[:12], ct[12:]
        return ChaCha20.new(key=self.key, nonce=nonce).decrypt(body)


class CBCBlockCipher:
    BLOCK = 16

    def _enc_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    def _dec_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    def encrypt(self, pt: bytes) -> bytes:
        n = self.BLOCK - (len(pt) % self.BLOCK)
        padded = pt + bytes([n]) * n
        iv = os.urandom(self.BLOCK)
        out = bytearray(iv)
        prev = iv
        for i in range(0, len(padded), self.BLOCK):
            xored = bytes(a ^ b for a, b in zip(padded[i:i + self.BLOCK], prev))
            c = self._enc_block(xored)
            out += c
            prev = c
        return bytes(out)

    def decrypt(self, ct: bytes) -> bytes:
        if len(ct) < 2 * self.BLOCK or len(ct) % self.BLOCK:
            raise ValueError("bad CBC ciphertext length")
        iv, data = ct[:self.BLOCK], ct[self.BLOCK:]
        out = bytearray()
        prev = iv
        for i in range(0, len(data), self.BLOCK):
            c = data[i:i + self.BLOCK]
            xored = self._dec_block(c)
            out += bytes(a ^ b for a, b in zip(xored, prev))
            prev = c
        n = out[-1]
        if n < 1 or n > self.BLOCK or out[-n:] != bytes([n]) * n:
            raise ValueError("bad PKCS#7 padding")
        return bytes(out[:-n])


class SPECKPart(CBCBlockCipher):
    def __init__(self, key: bytes):
        self.key_int = int.from_bytes(key, "big")
        self.sp = SpeckCipher(self.key_int, key_size=128, block_size=128)

    def _enc_block(self, b):
        return self.sp.encrypt(int.from_bytes(b, "big")).to_bytes(16, "big")

    def _dec_block(self, b):
        return self.sp.decrypt(int.from_bytes(b, "big")).to_bytes(16, "big")


class SIMONPart(CBCBlockCipher):
    def __init__(self, key: bytes):
        self.key_int = int.from_bytes(key, "big")
        self.sm = SimonCipher(self.key_int, key_size=128, block_size=128)

    def _enc_block(self, b):
        return self.sm.encrypt(int.from_bytes(b, "big")).to_bytes(16, "big")

    def _dec_block(self, b):
        return self.sm.decrypt(int.from_bytes(b, "big")).to_bytes(16, "big")


class HDHLPart(CBCBlockCipher):
    BLOCK = 8

    def __init__(self, key: bytes):
        self.h = HDHL(key)

    def _enc_block(self, b):
        return self.h.encrypt_block(b)

    def _dec_block(self, b):
        return self.h.decrypt_block(b)


class ParallelHybridCipher:
    def __init__(self, chacha_key, hdhl_key, speck_key, simon_key):
        self.chacha = ChaCha20Part(chacha_key)
        self.hdhl   = HDHLPart(hdhl_key)
        self.speck  = SPECKPart(speck_key)
        self.simon  = SIMONPart(simon_key)
        self._pool  = ThreadPoolExecutor(max_workers=4)

    # ---- splitting ----
    @staticmethod
    def _split(data: bytes, n: int = 4):
        if not data:
            return [b""] * n
        size = math.ceil(len(data) / n)
        return [data[i * size:(i + 1) * size] for i in range(n)]

    # ---- encryption paths ----
    def encrypt(self, plaintext: str) -> bytes:
        """Local splitting mode."""
        parts = self._split(plaintext.encode(), 4)
        return self._encrypt_parts(parts)

    def encrypt_with_parts(self, parts) -> bytes:
        """
        Encrypt with parts supplied externally (e.g. by AWS Lambda).
        `parts` must be a list/tuple of 4 byte strings.
        """
        if not isinstance(parts, (list, tuple)) or len(parts) != 4:
            raise ValueError("parts must be a list of 4 byte strings")
        parts = [p if isinstance(p, (bytes, bytearray)) else bytes.fromhex(p)
                 for p in parts]
        return self._encrypt_parts(parts)

    def _encrypt_parts(self, parts) -> bytes:
        p1, p2, p3, p4 = parts
        futs = {
            "chacha": self._pool.submit(self.chacha.encrypt, p1),
            "hdhl":   self._pool.submit(self.hdhl.encrypt,   p2),
            "speck":  self._pool.submit(self.speck.encrypt,  p3),
            "simon":  self._pool.submit(self.simon.encrypt,  p4),
        }
        res = {k: f.result() for k, f in futs.items()}
        return json.dumps({k: v.hex() for k, v in res.items()}).encode()

    # ---- decryption ----
    def decrypt(self, ciphertext: bytes) -> str:
        d = json.loads(ciphertext.decode())
        cb = {k: bytes.fromhex(v) for k, v in d.items()}
        futs = {
            "chacha": self._pool.submit(self.chacha.decrypt, cb["chacha"]),
            "hdhl":   self._pool.submit(self.hdhl.decrypt,   cb["hdhl"]),
            "speck":  self._pool.submit(self.speck.decrypt,  cb["speck"]),
            "simon":  self._pool.submit(self.simon.decrypt,  cb["simon"]),
        }
        res = {k: f.result() for k, f in futs.items()}
        return (res["chacha"] + res["hdhl"] + res["speck"] + res["simon"]).decode()

    def close(self):
        self._pool.shutdown(wait=True)


if __name__ == "__main__":
    c = ParallelHybridCipher(
        os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16),
    )
    t = "Hybrid-A: ChaCha20 + HDHL + SPECK + SIMON (all CBC)"
    ct = c.encrypt(t)
    pt = c.decrypt(ct)
    print("plaintext :", t)
    print("decrypted :", pt)
    assert pt == t

    # test encrypt_with_parts with local split parts
    parts = c._split(t.encode(), 4)
    ct2 = c.encrypt_with_parts(parts)
    pt2 = c.decrypt(ct2)
    print("parts mode:", pt2)
    assert pt2 == t
    print("PASS")
    c.close()