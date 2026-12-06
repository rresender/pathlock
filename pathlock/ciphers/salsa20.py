"""Salsa20/20: 32-byte key, 64-bit nonce, 64-bit block counter from 0.

Signature in a binary: the same "expand 32-byte k" constant as ChaCha, but spread over the
diagonal of the state (words 0, 5, 10, 15), rotations 7/9/13/18, column then row rounds.
"""
from __future__ import annotations

import struct

NAME = "salsa20"
IV_LEN = 8
C_FILE = "salsa20.c"

M32 = 0xFFFFFFFF
SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    b ^= _rotl((a + d) & M32, 7)
    c ^= _rotl((b + a) & M32, 9)
    d ^= _rotl((c + b) & M32, 13)
    a ^= _rotl((d + c) & M32, 18)
    return a, b, c, d


_ROUNDS = ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),   # columns
           (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14))   # rows


def block(key: bytes, counter: int, nonce: bytes) -> bytes:
    k = struct.unpack("<8I", key)
    n = struct.unpack("<2I", nonce)
    state = [SIGMA[0], *k[:4], SIGMA[1], *n, counter & M32, (counter >> 32) & M32,
             SIGMA[2], *k[4:], SIGMA[3]]
    x = state[:]
    for _ in range(10):
        for a, b, c, d in _ROUNDS:
            x[a], x[b], x[c], x[d] = quarter_round(x[a], x[b], x[c], x[d])
    return struct.pack("<16I", *((v + s) & M32 for v, s in zip(x, state)))


def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = block(key, off // 64, iv)
        out += bytes(p ^ k for p, k in zip(data[off:off + 64], ks))
    return bytes(out)
