# TTEA.py

import os
from typing import List

_INV_37_MOD_128 = pow(37, -1, 128)   # = 45


class TTEA:
    DELTA  = 0x9E3779B9
    SBOX   = [((i * 0x5B) + 0x9E) & 0xFF for i in range(256)]

    def __init__(self, key: bytes):
        if len(key) not in (16, 32):
            raise ValueError("TTEA key must be 16 or 32 bytes")
        self.key   = key
        self.rounds = 20
        self.key_schedule = self._generate_key_schedule()

        # precomputed inverse S-box
        self._inv_sbox = [0] * 256
        for i, v in enumerate(self.SBOX):
            self._inv_sbox[v] = i

    # ---- key schedule ----
    def _generate_key_schedule(self) -> List[bytes]:
        subkeys   = []
        key_int   = int.from_bytes(self.key, "big")
        key_bits  = key_int.bit_length()
        for r in range(self.rounds):
            mixed = key_int ^ (self.DELTA * (r + 1))
            mixed = ((mixed << 7) | (mixed >> (key_bits - 7))) & ((1 << 128) - 1)
            subkeys.append(mixed.to_bytes(16, "big"))
        return subkeys

    # ---- primitives ----
    def _sbox_substitute(self, block: int) -> int:
        result = 0
        for i in range(16):
            byte = (block >> (i * 8)) & 0xFF
            result |= self.SBOX[byte] << (i * 8)
        return result

    def _inverse_sbox(self, block: int) -> int:
        result = 0
        for i in range(16):
            byte = (block >> (i * 8)) & 0xFF
            result |= self._inv_sbox[byte] << (i * 8)
        return result

    def _permute(self, block: int) -> int:
        result = 0
        for i in range(128):
            if (block >> i) & 1:
                new_pos = (i * 37 + 11) % 128
                result |= 1 << new_pos
        return result

    def _inverse_permute(self, block: int) -> int:
        result = 0
        inv = _INV_37_MOD_128
        for i in range(128):
            if (block >> i) & 1:
                orig_pos = ((i - 11) * inv) % 128
                result |= 1 << orig_pos
        return result

    def _round_function(self, block: int, subkey: bytes, round_num: int) -> int:
        key_int     = int.from_bytes(subkey, "big")
        mixed       = block ^ key_int
        substituted = self._sbox_substitute(mixed)
        permuted    = self._permute(substituted)
        return (permuted ^ (round_num * self.DELTA)) & ((1 << 128) - 1)

    # ---- per-block ----
    def encrypt_block(self, plaintext: bytes) -> bytes:
        if len(plaintext) != 16:
            raise ValueError("TTEA block size is 128 bits (16 bytes)")
        block = int.from_bytes(plaintext, "big")
        for r in range(self.rounds):
            block = self._round_function(block, self.key_schedule[r], r)
        block ^= int.from_bytes(self.key_schedule[-1], "big")
        return block.to_bytes(16, "big")

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != 16:
            raise ValueError("TTEA block size is 128 bits (16 bytes)")
        block = int.from_bytes(ciphertext, "big")
        block ^= int.from_bytes(self.key_schedule[-1], "big")
        for r in reversed(range(self.rounds)):
            block ^= (r * self.DELTA)
            block  = self._inverse_permute(block)
            block  = self._inverse_sbox(block)
            block ^= int.from_bytes(self.key_schedule[r], "big")
        return block.to_bytes(16, "big")

    # ---- multi-block with PKCS#7 ----
    def encrypt(self, plaintext: bytes) -> bytes:
        padding_len = 16 - (len(plaintext) % 16)
        padded      = plaintext + bytes([padding_len] * padding_len)
        return b"".join(
            self.encrypt_block(padded[i:i + 16])
            for i in range(0, len(padded), 16)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not ciphertext or len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext must be non-empty and a multiple of 16 bytes")
        plaintext = b"".join(
            self.decrypt_block(ciphertext[i:i + 16])
            for i in range(0, len(ciphertext), 16)
        )
        padding_len = plaintext[-1]
        if not 1 <= padding_len <= 16:
            raise ValueError("Invalid PKCS#7 padding")
        if plaintext[-padding_len:] != bytes([padding_len]) * padding_len:
            raise ValueError("Invalid PKCS#7 padding")
        return plaintext[:-padding_len]


if __name__ == "__main__":
    key = os.urandom(16)
    t = TTEA(key)

    # block-level test
    blk = os.urandom(16)
    assert t.decrypt_block(t.encrypt_block(blk)) == blk

    # multi-block test
    for pt in [b"", b"a", b"hello", b"a" * 100, os.urandom(1000)]:
        ct = t.encrypt(pt)
        pt2 = t.decrypt(ct)
        assert pt2 == pt, f"round-trip failed for {len(pt)} bytes"
        print(f"  len={len(pt):5d}  round-trip OK")

    print("TTEA: ALL TESTS PASS")