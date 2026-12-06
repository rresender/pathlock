"""XTEA in counter mode: 64-bit blocks, 128-bit key, 64-bit counter starting at the iv.

The 32-byte tree key is folded to 16 bytes (first half XOR second half) so every
bit of the derived key still matters. Words are big-endian, as in the reference code.

Signature in a binary: delta 0x9e3779b9, 32 cycles, ((v << 4) ^ (v >> 5)) + v,
key index sum & 3 and (sum >> 11) & 3.
"""
from __future__ import annotations

import struct

NAME = "xtea-ctr"
IV_LEN = 8
C_FILE = "xtea_ctr.c"

M32 = 0xFFFFFFFF
DELTA = 0x9E3779B9


def encrypt_block(v0: int, v1: int, k: tuple[int, int, int, int]) -> tuple[int, int]:
    s = 0
    for _ in range(32):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M32
        s = (s + DELTA) & M32
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M32
    return v0, v1


def fold_key(key: bytes) -> tuple[int, int, int, int]:
    a = struct.unpack(">4I", key[:16])
    b = struct.unpack(">4I", key[16:32])
    return tuple(x ^ y for x, y in zip(a, b))


def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    k = fold_key(key)
    ctr = struct.unpack(">Q", iv)[0]
    out = bytearray()
    for off in range(0, len(data), 8):
        v0, v1 = encrypt_block(ctr >> 32, ctr & M32, k)
        ks = struct.pack(">2I", v0, v1)
        out += bytes(p ^ s for p, s in zip(data[off:off + 8], ks))
        ctr = (ctr + 1) & 0xFFFFFFFFFFFFFFFF
    return bytes(out)
