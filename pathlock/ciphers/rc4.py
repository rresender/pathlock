"""RC4 keyed with key || iv (48 bytes).

Signature in a binary: a loop of 256 filling S[i] = i (KSA), a second 256 loop swapping
S[i] and S[j] with j += S[i] + key[i % keylen], then i/j swaps producing one byte at a time.
"""
from __future__ import annotations

NAME = "rc4"
IV_LEN = 16
C_FILE = "rc4.c"


def keystream(key: bytes, n: int) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return bytes(p ^ k for p, k in zip(data, keystream(key + iv, len(data))))
