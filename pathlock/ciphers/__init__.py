"""Cipher plugins.

Each plugin is a pair of files that must agree byte for byte:
  <name>.py  NAME, IV_LEN, C_FILE, encrypt(key32, iv, data) -> bytes  (used by the generator)
  <name>.c   static void cipher_xor(const uint8_t key[32], const uint8_t iv[IV_LEN],
                                    const uint8_t *in, uint8_t *out, size_t len)
             (pasted into the crackme; may use ROTL, le32, put_le32 from the template)

The cipher must not let a player go from the known prefix back to the key or to the
rest of the keystream, or the tree can be skipped entirely.
"""
from __future__ import annotations

from pathlib import Path
from types import ModuleType

from . import chacha20, rc4, salsa20, xtea_ctr

REGISTRY: dict[str, ModuleType] = {m.NAME: m for m in (chacha20, salsa20, rc4, xtea_ctr)}
NAMES = sorted(REGISTRY)


def get(name: str) -> ModuleType:
    try:
        return REGISTRY[name]
    except KeyError:
        raise ValueError(f"unknown cipher {name!r} (choose from {', '.join(NAMES)})") from None


def c_source(name: str) -> str:
    return (Path(__file__).parent / get(name).C_FILE).read_text()
