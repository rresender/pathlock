"""pathlock: generate crackmes whose decryption key is the path through a tree."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, ciphers, gen, header


def cmd_gen(a: argparse.Namespace) -> int:
    puzzle = gen.build(a.key.encode(), a.secret.encode(), a.prefix.encode(), nodes=a.nodes,
                       decoy_depth=a.decoy_depth, seed=a.seed, cipher=a.cipher,
                       bit_order=a.bit_order)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "tables.h").write_text(header.render(puzzle))
    (out / "crackme.c").write_text(header.render_source(puzzle))
    (out / "answer.json").write_text(json.dumps({
        "key": a.key, "secret": a.secret, "cipher": puzzle.cipher, "bit_order": a.bit_order,
        "seed": a.seed,
        "decoy_depth": a.decoy_depth, "nodes": len(puzzle.nodes),
    }, indent=2) + "\n")
    print(f"[+] {puzzle.cipher}, {a.bit_order} bits, {len(puzzle.nodes)} nodes, {puzzle.nbits} steps, 1 live path -> {out}/")
    print("[!] tables.h and answer.json give the solution away: ship only the binary")

    if a.build:
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            print("[-] no C compiler found", file=sys.stderr)
            return 1
        strip = [] if sys.platform == "darwin" else ["-s"]   # macOS ld: -s is obsolete
        cmd = [cc, "-O2", *strip, "-o", str(out / "crackme"), str(out / "crackme.c")]
        subprocess.run(cmd, check=True)
        print(f"[+] built {out / 'crackme'}")
    else:
        print(f"    build: cc -O2 -s -o {out}/crackme {out}/crackme.c")
    return 0


def cmd_solve(a: argparse.Namespace) -> int:
    puzzle = header.parse(Path(a.tables).read_text())
    print(f"[+] cipher: {puzzle.cipher}, bit order: {puzzle.bit_order}, live paths: {puzzle.count_live()}")
    ok = 0
    for key in puzzle.live_paths(limit=a.limit):
        plain = puzzle.decrypt(key).split(b"\0", 1)[0]
        good = plain.startswith(puzzle.prefix)
        ok += good
        shown = repr(plain) if good else "(wrong key: prefix mismatch)"
        print(f"    {key!r} -> {shown}")
    return 0 if ok else 1


def cmd_ciphers(_: argparse.Namespace) -> int:
    for name in ciphers.NAMES:
        doc = (ciphers.get(name).__doc__ or "").strip().splitlines()[0]
        print(f"  {name:10} {doc}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pathlock", description=__doc__)
    ap.add_argument("--version", action="version", version=f"pathlock {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen", help="generate a crackme (tables.h + crackme.c)")
    g.add_argument("--key", required=True, help="the answer: printable ASCII, 1..64 chars")
    g.add_argument("--secret", required=True, help="text revealed by the right key")
    g.add_argument("--prefix", default="FLAG{", help="known start of the secret (default: FLAG{)")
    g.add_argument("--cipher", default="chacha20", choices=[*ciphers.NAMES, "random"],
                   help="cipher that locks the secret (default: chacha20)")
    g.add_argument("--bit-order", default="lsb", choices=["lsb", "msb", "shuffle"],
                   help="order the key bits steer the walk (default: lsb)")
    g.add_argument("--decoy-depth", type=int, default=6,
                   help="max length of fake branches behind wrong doors (0 = none)")
    g.add_argument("--nodes", type=int, default=0, help="pad the tree with filler nodes")
    g.add_argument("--seed", type=int, help="reproducible output")
    g.add_argument("--out", default="out", help="output directory (default: out)")
    g.add_argument("--build", action="store_true", help="also compile with cc -O2 -s")
    g.set_defaults(func=cmd_gen)

    s = sub.add_parser("solve", help="reference solver: find the key from a tables.h")
    s.add_argument("tables", help="path to a generated tables.h")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(func=cmd_solve)

    c = sub.add_parser("ciphers", help="list available ciphers")
    c.set_defaults(func=cmd_ciphers)

    a = ap.parse_args(argv)
    try:
        return a.func(a)
    except ValueError as e:
        ap.error(str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
