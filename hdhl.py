# hdhl.py

import os

MASK64 = (1 << 64) - 1
DELTA  = 0x9E3779B9


def _rotl64(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64

def _rotr64(x, n):
    n %= 64
    return ((x >> n) | (x << (64 - n))) & MASK64


def _apply_xor_rotations(x, rotations):
    y = x
    for r in rotations:
        y ^= _rotl64(x, r)
    return y & MASK64


def _build_inverse_rows(rotations, width=64):
    """
    Return inv_cols such that
        x = XOR_{j: bit j of y is 1} inv_cols[j]
    inverts  y = M(x) = x ^ rotl(x, r1) ^ ...
    """
    M_cols = []
    for j in range(width):
        bit = 1 << j
        col = bit
        for r in rotations:
            col ^= _rotl64(bit, r)
        M_cols.append(col & MASK64)

    rows = [0] * width
    for j in range(width):
        cj = M_cols[j]
        for i in range(width):
            if (cj >> i) & 1:
                rows[i] |= (1 << j)

    id_rows = [1 << i for i in range(width)]

    for c in range(width):
        piv = -1
        for rr in range(c, width):
            if (rows[rr] >> c) & 1:
                piv = rr
                break
        if piv == -1:
            raise ValueError("Matrix is singular")

        rows[c], rows[piv]       = rows[piv], rows[c]
        id_rows[c], id_rows[piv] = id_rows[piv], id_rows[c]

        for rr in range(width):
            if rr != c and ((rows[rr] >> c) & 1):
                rows[rr]    ^= rows[c]
                id_rows[rr] ^= id_rows[c]

    inv_cols = [0] * width
    for i in range(width):
        row_i = id_rows[i]
        for j in range(width):
            if (row_i >> j) & 1:
                inv_cols[j] |= (1 << i)

    return inv_cols


def _apply_inverse(y, inv_cols):
    x = 0
    for j, col in enumerate(inv_cols):
        if (y >> j) & 1:
            x ^= col
    return x & MASK64


def _pick_invertible_rotations():
    candidates = [
        (7, 29),
        (13, 41),
        (11, 31),
        (5, 23),
        (3, 17),
    ]
    for rots in candidates:
        try:
            inv_cols = _build_inverse_rows(rots)
            # self-check
            for _ in range(20):
                x = int.from_bytes(os.urandom(8), "big")
                if _apply_inverse(_apply_xor_rotations(x, rots), inv_cols) != x:
                    raise ValueError("bad inverse")
            return rots, inv_cols
        except ValueError:
            continue
    raise RuntimeError("No invertible rotation set found")


XOR_ROTS, _INV_COLS = _pick_invertible_rotations()


class HDHL:
    ROUNDS     = 19
    BLOCK_SIZE = 8

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("HDHL key must be 16 bytes (128 bits)")
        self.master_key = key
        self.round_keys = self._key_schedule(key)

    # ---- key schedule ----
    def _key_schedule(self, key: bytes):
        k   = int.from_bytes(key, "big")
        k0  = (k >> 64) & MASK64
        k1  = k & MASK64

        schedule = []
        for r in range(self.ROUNDS):
            k0 = (k0 + DELTA + r) & MASK64
            k1 = (k1 + (DELTA ^ r)) & MASK64
            k0 = _rotl64(k0, 7)
            k1 = _rotl64(k1, 11)
            k0 ^= (k1 >> 13) & MASK64
            k1 ^= (k0 >> 17) & MASK64
            schedule.append((k0 & 0xFFFFFFFF, k1 & 0xFFFFFFFF))
        return schedule

    # ---- round primitives ----
    def _sponge_f(self, x: int, key: int) -> int:
        x = (x + key) & MASK64
        x = _apply_xor_rotations(x, XOR_ROTS)
        x = _rotl64(x, 13)
        return x

    def _inv_sponge_f(self, x: int, key: int) -> int:
        u = _rotr64(x, 13)
        z = _apply_inverse(u, _INV_COLS)
        return (z - key) & MASK64

    @staticmethod
    def _diffusion_layer(x: int) -> int:
        hi = (x >> 32) & 0xFFFFFFFF
        lo = x & 0xFFFFFFFF
        return ((lo << 32) | hi) & MASK64

    # ---- per-block ----
    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.BLOCK_SIZE:
            raise ValueError("Block must be 8 bytes")
        state = int.from_bytes(block, "big")
        for r in range(self.ROUNDS):
            rk_a, rk_b = self.round_keys[r]
            state ^= ((rk_a << 32) | rk_b) & MASK64
            state = self._sponge_f(state, rk_a)
            state = self._diffusion_layer(state)
        return state.to_bytes(self.BLOCK_SIZE, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.BLOCK_SIZE:
            raise ValueError("Block must be 8 bytes")
        state = int.from_bytes(block, "big")
        for r in reversed(range(self.ROUNDS)):
            rk_a, rk_b = self.round_keys[r]
            state = self._diffusion_layer(state)
            state = self._inv_sponge_f(state, rk_a)
            state ^= ((rk_a << 32) | rk_b) & MASK64
        return state.to_bytes(self.BLOCK_SIZE, "big")

   
    @staticmethod
    def _pad(data: bytes) -> bytes:
        n = 8 - (len(data) % 8)
        return data + bytes([n]) * n

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        if not data:
            raise ValueError("Empty data")
        n = data[-1]
        if n < 1 or n > 8 or data[-n:] != bytes([n]) * n:
            raise ValueError("Bad padding")
        return data[:-n]

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = self._pad(plaintext)
        return b"".join(
            self.encrypt_block(padded[i:i + 8])
            for i in range(0, len(padded), 8)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % 8 != 0:
            raise ValueError("Ciphertext length must be multiple of 8")
        padded = b"".join(
            self.decrypt_block(ciphertext[i:i + 8])
            for i in range(0, len(ciphertext), 8)
        )
        return self._unpad(padded)



if __name__ == "__main__":
    key = os.urandom(16)
    h = HDHL(key)

    # block-level test
    blk = os.urandom(8)
    assert h.decrypt_block(h.encrypt_block(blk)) == blk

    # multi-block test
    for pt in [b"", b"a", b"hello", b"a" * 100, os.urandom(1000)]:
        ct = h.encrypt(pt)
        pt2 = h.decrypt(ct)
        assert pt2 == pt, f"round-trip failed for {len(pt)} bytes"
        print(f"  len={len(pt):5d}  round-trip OK")

    print("HDHL: ALL TESTS PASS")