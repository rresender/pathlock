"""Mixing functions: how each visited node is folded into the running hash.

h starts at MIX_SEED and every step does h = mix(h, node.value). Each function must
change h for every different node value (no node can be skipped), so one wrong turn
changes every later hash. Python and C bodies must agree.

  rotl-add      h = rotl(h ^ v, MIX_ROT) + MIX_ADD
  mul-xorshift  h = (h ^ v) * MIX_ADD;  h ^= h >> MIX_ROT          (MIX_ADD is odd)
  xorshift-add  h ^= v; h ^= h << 13; h ^= h >> 17; h ^= h << 5;  h + MIX_ADD
"""
from __future__ import annotations

M32 = 0xFFFFFFFF


def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def _rotl_add(h: int, v: int, rot: int, add: int) -> int:
    return (rotl32(h ^ v, rot) + add) & M32


def _mul_xorshift(h: int, v: int, rot: int, add: int) -> int:
    h = ((h ^ v) * add) & M32
    return h ^ (h >> rot)


def _xorshift_add(h: int, v: int, rot: int, add: int) -> int:
    h ^= v
    h ^= (h << 13) & M32
    h ^= h >> 17
    h ^= (h << 5) & M32
    return (h + add) & M32


_PY = {"rotl-add": _rotl_add, "mul-xorshift": _mul_xorshift, "xorshift-add": _xorshift_add}

_C = {
    "rotl-add": "    return ROTL(h ^ v, MIX_ROT) + MIX_ADD;",
    "mul-xorshift": "    h = (h ^ v) * MIX_ADD;\n    return h ^ (h >> MIX_ROT);",
    "xorshift-add": ("    h ^= v;\n    h ^= h << 13;\n    h ^= h >> 17;\n    h ^= h << 5;\n"
                     "    return h + MIX_ADD;"),
}

# what to look for in a disassembly
SIGNATURES = {
    "rotl-add": "a rotate (ror/rol, or shl+shr+or) then an add of a constant",
    "mul-xorshift": "imul by an odd constant, then x ^ (x >> r)",
    "xorshift-add": "shifts 13, 17, 5 (Marsaglia xorshift32), then an add",
}

NAMES = sorted(_PY)


def get(name: str) -> str:
    if name not in _PY:
        raise ValueError(f"unknown mix {name!r} (choose from {', '.join(NAMES)})")
    return name


def apply(name: str, h: int, v: int, rot: int, add: int) -> int:
    return _PY[name](h, v, rot, add)


def c_function(name: str) -> str:
    return ("/* fold one node into the running hash */\n"
            "static inline uint32_t mix(uint32_t h, uint32_t v)\n{\n" + _C[get(name)] + "\n}")
