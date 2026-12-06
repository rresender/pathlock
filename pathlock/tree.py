"""The puzzle model: a bit-driven tree whose walk becomes a ChaCha20 key.

Node layout (also used in the generated C):  [u32 value][u16 child0][u16 child1]
Node 0 is the trap: both children point back to 0.
Step i reads licence bit p = positions[i]: (lic[p >> 3] >> (p & 7)) & 1.
Bit orders: lsb (p = i), msb (p = i ^ 7), shuffle (p = order[i], a random permutation).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import ciphers

M32 = 0xFFFFFFFF


def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


BIT_ORDERS = ("lsb", "msb", "shuffle")


def bit_positions(mode: str, nbits: int, order: list[int] | None = None) -> list[int]:
    """positions[i] = which licence bit is read at step i."""
    if mode == "lsb":
        return list(range(nbits))                 # char 0 bit 0, char 0 bit 1, ...
    if mode == "msb":
        return [i ^ 7 for i in range(nbits)]      # char 0 bit 7, char 0 bit 6, ...
    if mode == "shuffle":
        if order is None or sorted(order) != list(range(nbits)):
            raise ValueError("shuffle needs a permutation of 0..nbits-1")
        return list(order)
    raise ValueError(f"unknown bit order {mode!r} (choose from {', '.join(BIT_ORDERS)})")


def licence_bits(lic: bytes, positions: list[int] | None = None) -> list[int]:
    if positions is None:
        positions = list(range(len(lic) * 8))
    return [(lic[p >> 3] >> (p & 7)) & 1 for p in positions]


def bits_to_licence(bits: list[int], positions: list[int] | None = None) -> bytes:
    if positions is None:
        positions = list(range(len(bits)))
    out = bytearray(len(bits) // 8)
    for p, b in zip(positions, bits):
        out[p >> 3] |= b << (p & 7)
    return bytes(out)


@dataclass
class Puzzle:
    lic_len: int
    nodes: list[list[int]]      # [value, child0, child1]
    roots: list[int]            # roots[bit0] = node visited at step 0
    mix_seed: int
    mix_add: int
    mix_rot: int
    cipher: str = "chacha20"
    iv: bytes = b""
    prefix: bytes = b""
    ciphertext: bytes = b""
    bit_order: str = "lsb"
    order: list[int] = field(default_factory=list)   # only used by "shuffle"

    @property
    def nbits(self) -> int:
        return self.lic_len * 8

    @property
    def positions(self) -> list[int]:
        return bit_positions(self.bit_order, self.nbits, self.order or None)

    # ---- key derivation (mirrors derive_key() in template/crackme.c) ----
    def derive_key(self, lic: bytes) -> bytes:
        lic = lic[: self.lic_len].ljust(self.lic_len, b"\0")
        bits = licence_bits(lic, self.positions)
        k = [0] * 8
        node = self.roots[bits[0]]
        h = (rotl32(self.nodes[node][0] ^ self.mix_seed, self.mix_rot) + self.mix_add) & M32
        k[0] = h
        for i in range(1, self.nbits):
            node = self.nodes[node][1 + bits[i]]
            h = (rotl32(h ^ self.nodes[node][0], self.mix_rot) + self.mix_add) & M32
            k[i & 7] ^= h
        return struct.pack("<8I", *k)

    def decrypt(self, lic: bytes) -> bytes:
        return ciphers.get(self.cipher).encrypt(self.derive_key(lic), self.iv, self.ciphertext)

    # ---- solving: which paths survive all steps without hitting node 0 ----
    def _live_table(self) -> list[list[int]]:
        """table[i][n] = number of ways to finish from node n at step i (0 = dead)."""
        n_nodes, last = len(self.nodes), self.nbits - 1
        row = [1] * n_nodes
        row[0] = 0
        table = [row]
        for _ in range(last):
            prev = table[-1]
            row = [0] + [prev[self.nodes[n][1]] + prev[self.nodes[n][2]] for n in range(1, n_nodes)]
            table.append(row)
        table.reverse()          # table[0] = step 0 ... table[last] = last step
        return table

    def count_live(self) -> int:
        t = self._live_table()
        return t[0][self.roots[0]] + t[0][self.roots[1]]

    def live_paths(self, limit: int = 100) -> list[bytes]:
        t, last, found, pos = self._live_table(), self.nbits - 1, [], self.positions
        stack = [(self.roots[b], 0, [b]) for b in (1, 0) if t[0][self.roots[b]]]
        while stack and len(found) < limit:
            node, i, bits = stack.pop()
            if i == last:
                found.append(bits_to_licence(bits, pos))
                continue
            for b in (1, 0):
                nxt = self.nodes[node][1 + b]
                if t[i + 1][nxt]:
                    stack.append((nxt, i + 1, bits + [b]))
        return found
