"""ChaCha20 (RFC 8439): 32-byte key, 96-bit nonce, 32-bit block counter from 0.

Signature in a binary: "expand 32-byte k", rotations 16/12/8/7,
quarter rounds on columns (0,4,8,12) then diagonals (0,5,10,15), 10 double rounds.
"""
from __future__ import annotations

import struct

NAME = "chacha20"
IV_LEN = 12
C_FILE = "chacha20.c"

M32 = 0xFFFFFFFF
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b) & M32; d ^= a; d = _rotl(d, 16)
    c = (c + d) & M32; b ^= c; b = _rotl(b, 12)
    a = (a + b) & M32; d ^= a; d = _rotl(d, 8)
    c = (c + d) & M32; b ^= c; b = _rotl(b, 7)
    return a, b, c, d


_ROUNDS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [*CONSTANTS, *struct.unpack("<8I", key), counter & M32, *struct.unpack("<3I", nonce)]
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
