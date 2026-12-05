# simon.py


MASK64 = (1 << 64) - 1


class SimonCipher:
    # z sequences from the SIMON spec (z0..z4); 128/128 uses z3
    _Z3 = 0x7369F885192C0EF5

    def __init__(self, key, key_size=128, block_size=128):
        if key_size != 128 or block_size != 128:
            raise ValueError("This reference implementation supports only 128/128")

        self.rounds = 68
        self.key_size = key_size
        self.block_size = block_size

        k0 = (key >> 64) & MASK64
        k1 = key & MASK64
        self.round_keys = self._key_schedule(k0, k1)

    def _key_schedule(self, k0, k1):
        """Returns 68 round keys (64 bits each)."""
        c  = 0xFFFFFFFFFFFFFFFC
        ks = [k0, k1]
        z  = self._Z3

        for i in range(2, self.rounds):
            # tmp = S^-3(k[i-1]) ^ k[i-2] ^ S^-1(S^-3(k[i-1]))
            a = ((ks[i - 1] >> 3) | (ks[i - 1] << 61)) & MASK64   # S^-3
            b = ((a >> 1) ^ (a << 63)) & MASK64                   # S^-1(a)
            tmp = a ^ ks[i - 2] ^ b
            tmp ^= c
            tmp ^= (z >> ((i - 2) % 62)) & 1
            ks.append(tmp & MASK64)
        return ks

    @staticmethod
    def _round(x, y, k):
        """SIMON round: (x, y) -> (y ^ f(x) ^ k, x), f(x) = (S^1 x & S^8 x) ^ S^2 x."""
        s1 = ((x << 1) | (x >> 63)) & MASK64
        s8 = ((x << 8) | (x >> 56)) & MASK64
        s2 = ((x << 2) | (x >> 62)) & MASK64
        f  = (s1 & s8) ^ s2
        return (y ^ f ^ k) & MASK64, x

    @staticmethod
    def _round_inv(x_new, x_old, k):
        """Inverse SIMON round: given (x_{i+1}, x_i, k_i) recover x_{i-1}."""
        # forward: x_{i+1} = x_{i-1} ^ f(x_i) ^ k_i
        #        -> x_{i-1} = x_{i+1} ^ f(x_i) ^ k_i
        s1 = ((x_old << 1) | (x_old >> 63)) & MASK64
        s8 = ((x_old << 8) | (x_old >> 56)) & MASK64
        s2 = ((x_old << 2) | (x_old >> 62)) & MASK64
        f  = (s1 & s8) ^ s2
        return (x_new ^ f ^ k) & MASK64

    def encrypt(self, pt_int):
        x = (pt_int >> 64) & MASK64
        y = pt_int & MASK64
        for k in self.round_keys:
            x, y = self._round(x, y, k)
        return (x << 64) | y

    def decrypt(self, ct_int):
        x = (ct_int >> 64) & MASK64
        y = ct_int & MASK64
        # Reverse: at round i we have (x_{i+1}, x_i); recover x_{i-1}.
        for k in reversed(self.round_keys):
            x_new = x           # this is x_{i+1}
            x_old = y           # this is x_i
            x_prev = self._round_inv(x_new, x_old, k)
            x, y = x_old, x_prev
        return (x << 64) | y


# ---- self-test ----
if __name__ == "__main__":
    import os
    for _ in range(5):
        key = int.from_bytes(os.urandom(16), "big")
        pt  = int.from_bytes(os.urandom(16), "big")
        c   = SimonCipher(key)
        ct  = c.encrypt(pt)
        pt2 = c.decrypt(ct)
        assert pt2 == pt, "SIMON round-trip failed"
    print("SIMON: ALL TESTS PASS")