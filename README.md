# pathlock

Generate reverse-engineering challenges (crackmes) where **the decryption key is never stored**.
The program rebuilds it from the path your input takes through a tree of nodes. Type the right
key and the hidden text decrypts; type anything else and you get garbage.

```
your key ──► bits ──► path through the tree ──► running hash ──► ChaCha20 key ──► secret
```

Every generated crackme is different (random tree, random mixing constants, random nonce), so
there is no answer to look up: you have to reverse it.

> Puzzle-grade crypto. pathlock is for teaching and CTFs, not for protecting anything real.

## Quick start

```bash
git clone <this repo> && cd pathlock

python3 -m pathlock gen --key 'r3v3rs3_m3!' --secret 'FLAG{y0u_f0und_th3_p4th}' \
    --decoy-depth 8 --nodes 1500 --out challenge --build

./challenge/crackme
```

```
Enter key: r3v3rs3_m3!
FLAG{y0u_f0und_th3_p4th}
```

Output directory:

| File | Ship it? | What it is |
|---|---|---|
| `crackme` | yes | the compiled challenge |
| `crackme.c` | your call | generic source; reveals the algorithm, not the answer |
| `tables.h` | **no** | the tree, nonce and ciphertext (solvable offline) |
| `answer.json` | **no** | the key and secret |

No dependencies beyond Python 3.9+ and a C compiler.

## Options

| Option | Default | Effect |
|---|---|---|
| `--key` | required | the answer, printable ASCII, 1..64 chars (8 tree steps per char) |
| `--secret` | required | revealed by the right key; must start with `--prefix` |
| `--prefix` | `FLAG{` | known plaintext the crackme checks to accept a key |
| `--cipher` | `chacha20` | `chacha20`, `salsa20`, `rc4`, `xtea-ctr`, or `random` (player must identify it) |
| `--bit-order` | `lsb` | which key bit steers each step: `lsb` (bit 0 of each char first), `msb` (bit 7 first), `shuffle` (random order table in the binary) |
| `--decoy-depth` | `6` | max length of the fake branch behind every wrong door. `0` = wrong doors hit the trap immediately (easiest) |
| `--nodes` | `0` | pad the tree with unreachable filler nodes |
| `--seed` | random | reproducible output |
| `--build` | off | compile with `cc -O2 -s` |

## How it works

- **Nodes** are 8 bytes: `[u32 value][u16 child0][u16 child1]`. Node 0 is a trap that loops to
  itself.
- **Bits**: step `i` reads key bit `p = BIT_POS(i)`, i.e. `(key[p >> 3] >> (p & 7)) & 1`, where
  `BIT_POS(i)` is `i` (lsb), `i ^ 7` (msb) or `order[i]` (shuffle). The first bit picks one of two
  roots; every later bit picks a door.
- **Key derivation**: each visited node is mixed into a running hash
  (`h = rotl(h ^ value, r) + c`), and the hash is folded into 8 words = a 32-byte ChaCha20 key.
  One wrong turn changes every later hash, so there is no partial credit.
- **Cipher**: pluggable, random IV per crackme. See below.
- **Check**: the decrypted text must start with the prefix.
- **Generator**: lays the real path, hangs a decoy chain off every wrong door (each decoy dies
  before the last step), adds filler, shuffles node numbers, and refuses to emit a puzzle unless
  exactly one path survives.

### Why it is solvable

Brute force is out of the question (8 bits per character). The structure leaks the path: wrong
doors lead to branches that die. A solver that looks ahead (memoised count of paths that survive
to the last step) recovers the key in milliseconds. `--decoy-depth` controls how far ahead you
have to look.

## Ciphers

`python3 -m pathlock ciphers` lists them. Each one leaves a different fingerprint to recognise:

| Cipher | What to look for in the binary |
|---|---|
| `chacha20` | `expand 32-byte k`, rotations 16/12/8/7, columns then diagonals |
| `salsa20` | same constant spread over state words 0/5/10/15, rotations 7/9/13/18 |
| `rc4` | 256-iteration loop `S[i] = i`, then swaps with `j += S[i] + key[i % len]` |
| `xtea-ctr` | delta `0x9e3779b9`, 32 rounds, `(v << 4) ^ (v >> 5)` |

A plugin is two files that must agree byte for byte: `ciphers/<name>.py` (`encrypt(key32, iv, data)`)
and `ciphers/<name>.c` (`cipher_xor(...)`, pasted into the template). The tests check the Python
half against published vectors and the C half against the Python half.

**Rule for new ciphers:** the player knows the prefix, so they know a few keystream bytes. The
cipher must not let them go from those bytes back to the key or the rest of the keystream
(no repeating-key XOR, no LCG keystreams), or the tree can be skipped entirely.

## Verifying a puzzle

```bash
python3 -m pathlock solve challenge/tables.h
```

The reference solver works from `tables.h`, so it is a check for authors. Players get only the
binary and have to rebuild that table themselves.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Every cipher against published test vectors (RFC 8439, Salsa20 spec, RC4, XTEA), every cipher's C code against its Python code, uniqueness of the live path across seeds and decoy
depths, header round trip, and a compiled crackme accepting only the right key.

## Roadmap

- `--extra-live K`: several surviving paths, only one decrypts (forces checking each candidate)
- other mixing functions and node layouts
- optional obfuscation of the tables (XOR-masked, split arrays)
- difficulty presets (`--level easy|medium|hard`)

## License

MIT
