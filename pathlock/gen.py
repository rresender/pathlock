"""Build a puzzle: lay the live paths through a shuffled tree full of decoys."""
from __future__ import annotations

import random

from . import ciphers, mixes
from .tree import BIT_ORDERS, Puzzle, bit_positions, licence_bits

MAX_NODES = 0xFFFF                       # children are u16
MAX_EXTRA_LIVE = 32
PRINTABLE = bytes(range(0x21, 0x7F))     # what a player can type (no space)

# knobs and their values when nothing is said
DEFAULTS = dict(decoy_depth=6, nodes=0, cipher="chacha20", bit_order="lsb", extra_live=0,
                mix="rotl-add")

LEVELS = {
    "easy":   dict(decoy_depth=2, nodes=0, cipher="chacha20", bit_order="lsb", extra_live=0,
                   mix="rotl-add"),
    "medium": dict(decoy_depth=6, nodes=1500, cipher="random", bit_order="msb", extra_live=2,
                   mix="random"),
    "hard":   dict(decoy_depth=16, nodes=6000, cipher="random", bit_order="shuffle", extra_live=8,
                   mix="random"),
}


def build(licence: bytes, secret: bytes, prefix: bytes = b"FLAG{", nodes: int = 0,
          decoy_depth: int = 6, seed: int | None = None, cipher: str = "chacha20",
          bit_order: str = "lsb", extra_live: int = 0, mix: str = "rotl-add") -> Puzzle:
    """Return a puzzle where `licence` is the only key that decrypts `secret`.

    decoy_depth: max length of the dead branch behind every unused door (0 = straight to the trap).
    nodes:       pad the table with unreachable filler nodes up to this count.
    cipher:      a name from ciphers.NAMES, or "random".
    bit_order:   lsb | msb | shuffle - the order the licence bits steer the walk.
    extra_live:  fake keys whose paths also survive every step but do not decrypt.
    mix:         a name from mixes.NAMES, or "random".
    """
    _validate(licence, secret, prefix, extra_live)
    if bit_order not in BIT_ORDERS:
        raise ValueError(f"unknown bit order {bit_order!r} (choose from {', '.join(BIT_ORDERS)})")
    rng = random.Random(seed)
    cipher = rng.choice(ciphers.NAMES) if cipher == "random" else ciphers.get(cipher).NAME
    mix = rng.choice(mixes.NAMES) if mix == "random" else mixes.get(mix)
    nb = len(licence) * 8
    order = rng.sample(range(nb), nb) if bit_order == "shuffle" else []
    positions = bit_positions(bit_order, nb, order or None)
    fakes = _fake_keys(licence, extra_live, rng)

    table: list[list[int]] = [[rng.getrandbits(32), 0, 0]]   # node 0: the trap
    step_of: dict[int, int] = {}                              # live node -> its step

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

    # 1. lay every live path (real key first). Paths share nodes while their bits agree,
    #    like words sharing a prefix in a dictionary (a trie).
    roots = [0, 0]
    for key in (licence, *fakes):
        bits = licence_bits(key, positions)
        if not roots[bits[0]]:
            roots[bits[0]] = new_node()
            step_of[roots[bits[0]]] = 0
        cur = roots[bits[0]]
        for i in range(1, nb):
            door = 1 + bits[i]
            if not table[cur][door]:
                table[cur][door] = new_node()
                step_of[table[cur][door]] = i
            cur = table[cur][door]

    # 2. every door no live path uses leads into a dead decoy branch
    for b in (0, 1):
        if not roots[b]:
            roots[b] = decoy(0)
    for n, i in list(step_of.items()):
        if i < nb - 1:
            for door in (1, 2):
                if not table[n][door]:
                    table[n][door] = decoy(i + 1)

    # 3. filler nodes nobody points to, wired at random (noise for the reverser)
    first_filler = len(table)
    while len(table) < nodes:
        new_node()
    if len(table) > MAX_NODES:
        raise ValueError(f"tree needs {len(table)} nodes, more than {MAX_NODES}; "
                         "lower --decoy-depth or --extra-live, or use a shorter key")
    for n in range(first_filler, len(table)):
        table[n][1], table[n][2] = rng.randrange(len(table)), rng.randrange(len(table))

    # 4. doors of last-step nodes are never taken: make them look normal
    for n, i in step_of.items():
        if i == nb - 1:
            table[n][1], table[n][2] = rng.randrange(len(table)), rng.randrange(len(table))

    table, roots = _shuffle(table, roots, rng)

    puzzle = Puzzle(
        lic_len=len(licence), nodes=table, roots=roots,
        mix_seed=rng.getrandbits(32), mix_add=rng.getrandbits(32) | 1,
        mix_rot=rng.choice([r for r in range(5, 28) if r not in (8, 16, 24)]),
        cipher=cipher, iv=rng.randbytes(ciphers.get(cipher).IV_LEN), prefix=prefix,
        bit_order=bit_order, order=order, mix=mix,
    )
    padded = secret + b"\0" * (16 - len(secret) % 16)            # always >= 1 NUL
    puzzle.ciphertext = ciphers.get(cipher).encrypt(puzzle.derive_key(licence), puzzle.iv, padded)

    # refuse to emit a puzzle that is not exactly what was asked for
    live = puzzle.count_live()
    if live != 1 + len(fakes):
        raise RuntimeError(f"generator bug: {live} live paths instead of {1 + len(fakes)}")
    if any(puzzle.decrypt(f).startswith(prefix) for f in fakes):
        raise RuntimeError("a fake key decrypts to the prefix (about 1 in 2^40): use another seed")
    return puzzle


# look-alike swaps a person would make: leetspeak both ways
_LEET = {
    "a": "4@", "b": "8", "e": "3", "g": "9", "i": "1!", "l": "1", "o": "0", "s": "5$", "t": "7",
    "z": "2", "4": "aA", "8": "bB", "3": "eE", "9": "gG", "1": "iIl", "0": "oO", "5": "sS",
    "7": "tT", "2": "zZ", "@": "a", "$": "s", "!": "i1",
}
_CLASSES = [bytes(range(0x61, 0x7B)), bytes(range(0x41, 0x5B)), bytes(range(0x30, 0x3A)),
            bytes(b for b in PRINTABLE if not chr(b).isalnum())]


def _variant(c: int, rng: random.Random) -> int:
    """A different typeable character that could pass for `c`."""
    ch = chr(c)
    near = set(_LEET.get(ch.lower(), "")) | ({ch.swapcase()} if ch.isalpha() else set())
    near = sorted(x for x in near if x != ch and 0x21 <= ord(x) < 0x7F)
    if near and rng.random() < 0.6:
        return ord(rng.choice(near))
    for cls in _CLASSES:                       # otherwise: same kind of character
        if c in cls:
            return rng.choice([b for b in cls if b != c])
    return rng.choice([b for b in PRINTABLE if b != c])


def _fake_keys(licence: bytes, k: int, rng: random.Random) -> list[bytes]:
    """k distinct keys that look like the real one: same start, then look-alike edits.

    Random tails would give the real key away at a glance (it is the one that reads like
    a word). Look-alikes force the player to try every candidate.
    """
    fakes: set[bytes] = set()
    tries = 0
    while len(fakes) < k:
        tries += 1
        j = rng.randrange(len(licence))        # first character that differs
        fake = bytearray(licence)
        if tries > 200 * k:                    # tiny keys: run out of look-alikes
            fake[j] = rng.choice([b for b in PRINTABLE if b != licence[j]])
        else:
            fake[j] = _variant(licence[j], rng)
            later = range(j + 1, len(licence))         # up to 2 more edits: a typo, not a rewrite
            for i in rng.sample(later, rng.randint(0, min(2, len(later)))):
                fake[i] = _variant(licence[i], rng)
        fakes.add(bytes(fake))
    return sorted(fakes)          # sorted: set order is not reproducible across runs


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


def _validate(licence: bytes, secret: bytes, prefix: bytes, extra_live: int) -> None:
    if not 1 <= len(licence) <= 64:
        raise ValueError("licence must be 1..64 bytes")
    if any(b < 0x20 or b > 0x7E for b in licence):
        raise ValueError("licence must be printable ASCII (it is typed at a prompt)")
    if not prefix or not secret.startswith(prefix):
        raise ValueError("secret must start with the prefix (the crackme checks it)")
    if b"\0" in secret:
        raise ValueError("secret cannot contain NUL bytes")
    if not 0 <= extra_live <= MAX_EXTRA_LIVE:
        raise ValueError(f"extra_live must be 0..{MAX_EXTRA_LIVE}")
