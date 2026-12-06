"""Build a puzzle: lay the licence path through a shuffled tree full of decoys."""
from __future__ import annotations

import random

from . import ciphers
from .tree import BIT_ORDERS, Puzzle, bit_positions, licence_bits

MAX_NODES = 0xFFFF  # children are u16


def build(licence: bytes, secret: bytes, prefix: bytes = b"FLAG{", nodes: int = 0,
          decoy_depth: int = 6, seed: int | None = None, cipher: str = "chacha20",
          bit_order: str = "lsb") -> Puzzle:
    """Return a puzzle whose only live path spells `licence`.

    decoy_depth: max length of the fake branch hanging off every wrong door.
                 0 = wrong doors lead straight to the trap (easiest).
    nodes:       pad the table with unreachable filler nodes up to this count.
    cipher:      a name from ciphers.NAMES, or "random".
    bit_order:   lsb | msb | shuffle - the order the licence bits steer the walk.
    """
    _validate(licence, secret, prefix)
    rng = random.Random(seed)
    cipher = rng.choice(ciphers.NAMES) if cipher == "random" else ciphers.get(cipher).NAME
    if bit_order not in BIT_ORDERS:
        raise ValueError(f"unknown bit order {bit_order!r} (choose from {', '.join(BIT_ORDERS)})")
    nb = len(licence) * 8
    order = rng.sample(range(nb), nb) if bit_order == "shuffle" else []
    bits = licence_bits(licence, bit_positions(bit_order, nb, order or None))

    table: list[list[int]] = [[rng.getrandbits(32), 0, 0]]   # node 0: the trap

    def new_node() -> int:
        table.append([rng.getrandbits(32), 0, 0])
        return len(table) - 1

    def decoy(step: int) -> int:
        """A chain that starts at `step` and dies before the last step."""
        room = nb - 1 - step            # chain must end by step nb-2
        if decoy_depth <= 0 or room <= 0:
            return 0
        chain = [new_node() for _ in range(rng.randint(1, min(decoy_depth, room)))]
        for a, b in zip(chain, chain[1:]):
            table[a][1 + rng.getrandbits(1)] = b      # one random door continues
        return chain[0]                               # the last link has no exits

    # the real path: true[i] is the node visited at step i
    true = [new_node() for _ in range(nb)]
    roots = [0, 0]
    roots[bits[0]] = true[0]
    roots[1 - bits[0]] = decoy(0)
    for i in range(1, nb):
        table[true[i - 1]][1 + bits[i]] = true[i]
        table[true[i - 1]][1 + (1 - bits[i])] = decoy(i)

    # filler nodes nobody points to, wired at random (noise for the reverser)
    first_filler = len(table)
    while len(table) < nodes:
        new_node()
    if len(table) > MAX_NODES:
        raise ValueError(f"tree needs {len(table)} nodes, more than {MAX_NODES}; lower --decoy-depth")
    for n in range(first_filler, len(table)):
        table[n][1], table[n][2] = rng.randrange(len(table)), rng.randrange(len(table))
    # the last real node's doors are never taken: make them look normal
    table[true[-1]][1], table[true[-1]][2] = rng.randrange(len(table)), rng.randrange(len(table))

    table, roots = _shuffle(table, roots, rng)

    puzzle = Puzzle(
        lic_len=len(licence), nodes=table, roots=roots,
        mix_seed=rng.getrandbits(32), mix_add=rng.getrandbits(32) | 1,
        mix_rot=rng.choice([r for r in range(5, 28) if r not in (8, 16, 24)]),
        cipher=cipher, iv=rng.randbytes(ciphers.get(cipher).IV_LEN), prefix=prefix,
        bit_order=bit_order, order=order,
    )
    padded = secret + b"\0" * (16 - len(secret) % 16)            # always >= 1 NUL
    puzzle.ciphertext = ciphers.get(cipher).encrypt(puzzle.derive_key(licence), puzzle.iv, padded)

    live = puzzle.count_live()
    if live != 1:  # should never happen; refuse to emit an ambiguous puzzle
        raise RuntimeError(f"generator bug: {live} live paths instead of 1")
    return puzzle


def _shuffle(table, roots, rng):
    """Renumber every node except the trap so the path is not 1, 2, 3..."""
    ids = list(range(1, len(table)))
    new_ids = ids[:]
    rng.shuffle(new_ids)
    remap = {0: 0, **dict(zip(ids, new_ids))}
    out = [None] * len(table)
    for old, (value, c0, c1) in enumerate(table):
        out[remap[old]] = [value, remap[c0], remap[c1]]
    return out, [remap[r] for r in roots]


def _validate(licence: bytes, secret: bytes, prefix: bytes) -> None:
    if not 1 <= len(licence) <= 64:
        raise ValueError("licence must be 1..64 bytes")
    if any(b < 0x20 or b > 0x7E for b in licence):
        raise ValueError("licence must be printable ASCII (it is typed at a prompt)")
    if not prefix or not secret.startswith(prefix):
        raise ValueError("secret must start with the prefix (the crackme checks it)")
    if b"\0" in secret:
        raise ValueError("secret cannot contain NUL bytes")
