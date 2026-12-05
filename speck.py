# speck.py


MASK64 = (1 << 64) - 1


class SpeckCipher:
    def __init__(self, key, key_size=128, block_size=128):
        if key_size != 128 or block_size != 128:
            raise ValueError("This reference implementation supports only 128/128")
        if not (0 <= key <= MASK64 << 64 | MASK64):
            raise ValueError("key must fit in 128 bits")

        self.rounds = 32
        self.key_size = key_size
        self.block_size = block_size

        # split key into 2 x 64-bit words (big-endian order matching
        # int.from_bytes(key_bytes, "big"))
        k0 = (key >> 64) & MASK64
        k1 = key & MASK64

        self.round_keys = self._key_schedule(k0, k1)

    def _key_schedule(self, k0, k1):
        """Returns 32 round keys, each 64 bits."""
        # key words: l[0..1] = [k1, k0] conceptually; SPECK-128/128 schedule
        l = [k1, k0]
        ks = [k0]
        for i in range(self.rounds - 1):
            # l[i] <- (S^-8(l[i]) + ks[i]) ^ i ; ks[i+1] <- S^3(ks[i]) ^ l_new
            li = ((l[i] >> 8) | (l[i] << 56)) & MASK64   # rotr 8
            li = (li + ks[i]) & MASK64
            li ^= i
            l.append(li)
            ks.append((((ks[i] << 3) | (ks[i] >> 61)) & MASK64) ^ li)
        return ks

    @staticmethod
    def _round(x, y, k):
        """SPECK round: (x, y) -> (y, S^-alpha(x) + y ^ k)."""
        x = ((x >> 8) | (x << 56)) & MASK64        # rotr 8
        x = (x + y) & MASK64
        x ^= k
        y = ((y << 3) | (y >> 61)) & MASK64        # rotl 3
        y ^= x
        return x, y

    @staticmethod
    def _round_inv(x, y, k):
        """Inverse SPECK round."""
        y ^= x
        y = ((y >> 3) | (y << 61)) & MASK64        # rotr 3
        x ^= k
        x = (x - y) & MASK64
        x = ((x << 8) | (x >> 56)) & MASK64        # rotl 8
        return x, y

    def encrypt(self, pt_int):
        x = (pt_int >> 64) & MASK64
        y = pt_int & MASK64
        for k in self.round_keys:
            x, y = self._round(x, y, k)
        return (x << 64) | y

    def decrypt(self, ct_int):
        x = (ct_int >> 64) & MASK64
        y = ct_int & MASK64
        for k in reversed(self.round_keys):
            x, y = self._round_inv(x, y, k)
        return (x << 64) | y


# ---- self-test ----
if __name__ == "__main__":
    import os
    for _ in range(5):
        key = int.from_bytes(os.urandom(16), "big")
        pt  = int.from_bytes(os.urandom(16), "big")
        c   = SpeckCipher(key)
        ct  = c.encrypt(pt)
        pt2 = c.decrypt(ct)
        assert pt2 == pt, "SPECK round-trip failed"
    print("SPECK: ALL TESTS PASS")