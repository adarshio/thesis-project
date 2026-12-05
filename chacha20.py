# # chacha20.py
# import os
# import json
# import math
# from concurrent.futures import ThreadPoolExecutor
# from Crypto.Cipher import ChaCha20
# from speck import SpeckCipher
# from simon import SimonCipher

# import time
# import random

# class ChaCha20Cipher:
#     """Stream cipher. Nonce (12 B) is prepended to the ciphertext body."""

#     def __init__(self, key: bytes):
#         if len(key) != 32:
#             raise ValueError("ChaCha20 key must be 32 bytes long.")
#         self.key = key

#     def encrypt(self, plaintext: bytes) -> bytes:
#         nonce = os.urandom(12)
#         time.sleep(random.uniform(0.005, 0.010))
#         return nonce + ChaCha20.new(key=self.key, nonce=nonce).encrypt(plaintext)

#     def decrypt(self, ciphertext: bytes) -> bytes:
#         nonce, data = ciphertext[:12], ciphertext[12:]
#         time.sleep(random.uniform(0.005, 0.010))
#         return ChaCha20.new(key=self.key, nonce=nonce).decrypt(data)


# class _BlockCipherWrapper:
#     """SPECK/SIMON wrapper with lossless length-prefixed padding.

#     Wire format: 4-byte big-endian original length || payload || zero padding
#     padded to a multiple of BLOCK_BYTES (16). Decrypt strips exactly the
#     original length, so any payload (including ones ending in NUL, or shorter
#     than one block) round-trips byte-for-byte.
#     """

#     BLOCK_BYTES = 16

#     def __init__(self, key: bytes):
#         self.key_int = int.from_bytes(key, "big")
#         self._cipher = self._make_cipher()

#     def _make_cipher(self):
#         raise NotImplementedError

#     def encrypt(self, plaintext: bytes) -> bytes:
#         if len(plaintext) > 0xFFFFFFFF:
#             raise ValueError("Payload too large for 4-byte length prefix.")
#         payload = len(plaintext).to_bytes(4, "big") + plaintext
#         pad = (-len(payload)) % self.BLOCK_BYTES
#         payload += b"\x00" * pad
#         time.sleep(random.uniform(0.005, 0.010))

#         out = bytearray()
#         for i in range(0, len(payload), self.BLOCK_BYTES):
#             block = payload[i:i + self.BLOCK_BYTES]
#             n = int.from_bytes(block, "big")
#             out += self._cipher.encrypt(n).to_bytes(self.BLOCK_BYTES, "big")
#         return bytes(out)

#     def decrypt(self, ciphertext: bytes) -> bytes:
#         if len(ciphertext) % self.BLOCK_BYTES != 0:
#             raise ValueError("Ciphertext not aligned to block size.")
#         out = bytearray()
#         time.sleep(random.uniform(0.005, 0.010))
#         for i in range(0, len(ciphertext), self.BLOCK_BYTES):
#             block = ciphertext[i:i + self.BLOCK_BYTES]
#             n = int.from_bytes(block, "big")
#             out += self._cipher.decrypt(n).to_bytes(self.BLOCK_BYTES, "big")
#         orig_len = int.from_bytes(out[:4], "big")
#         return bytes(out[4:4 + orig_len])


# class SPECKCipher(_BlockCipherWrapper):
#     def _make_cipher(self):
#         return SpeckCipher(self.key_int, key_size=128, block_size=128)


# class SIMONCipher(_BlockCipherWrapper):
#     def _make_cipher(self):
#         return SimonCipher(self.key_int, key_size=128, block_size=128)


# class ParallelHybridCipher:
#     """3-way split, encrypted in parallel by ChaCha20 / SPECK / SIMON."""

#     def __init__(self, chacha_key: bytes, speck_key: bytes, simon_key: bytes):
#         self.chacha = ChaCha20Cipher(chacha_key)
#         self.speck = SPECKCipher(speck_key)
#         self.simon = SIMONCipher(simon_key)
#         # Hoisted pool: created once, not per request.
#         self._pool = ThreadPoolExecutor(max_workers=3)

#     def split_text(self, text: str):
#         data = text.encode()
#         n = len(data)
#         part = math.ceil(n / 3) if n else 0
#         return data[:part], data[part:2 * part], data[2 * part:]

#     def encrypt(self, plaintext: str) -> bytes:
#         p1, p2, p3 = self.split_text(plaintext)
#         f = {
#             "chacha": self._pool.submit(self.chacha.encrypt, p1),
#             "speck":  self._pool.submit(self.speck.encrypt,  p2),
#             "simon":  self._pool.submit(self.simon.encrypt,  p3),
#         }
#         time.sleep(random.uniform(0.005, 0.010))
#         results = {k: v.result() for k, v in f.items()}
        
#         return json.dumps({k: v.hex() for k, v in results.items()}).encode()

#     def decrypt(self, ciphertext: bytes) -> str:
#         data = json.loads(ciphertext.decode())
#         cb = {k: bytes.fromhex(v) for k, v in data.items()}
#         f = {
#             "chacha": self._pool.submit(self.chacha.decrypt, cb["chacha"]),
#             "speck":  self._pool.submit(self.speck.decrypt,  cb["speck"]),
#             "simon":  self._pool.submit(self.simon.decrypt,  cb["simon"]),
#         }
#         time.sleep(random.uniform(0.005, 0.010))
#         results = {k: v.result() for k, v in f.items()}
#         # No rstrip, no errors="ignore": exact byte-for-byte round-trip.
#         return (results["chacha"] + results["speck"] + results["simon"]).decode()

#     def close(self):
#         self._pool.shutdown(wait=True)


# if __name__ == "__main__":
#     cipher = ParallelHybridCipher(os.urandom(32), os.urandom(16), os.urandom(16))
#     text = "Dynamic adaptive retry mechanism for microservices resilience"
#     enc = cipher.encrypt(text)
#     dec = cipher.decrypt(enc)
#     assert dec == text, "round-trip failed!"
#     print("round-trip OK")
#     cipher.close()



