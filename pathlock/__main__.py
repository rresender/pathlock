"""pathlock: generate crackmes whose decryption key is the path through a tree."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import __version__, build, ciphers, gen, header, mixes


def settings(a: argparse.Namespace) -> dict:
    """defaults <- --level preset <- flags given explicitly"""
    s = dict(gen.DEFAULTS)
    if a.level:
        s.update(gen.LEVELS[a.level])
    s.update({k: getattr(a, k) for k in s if getattr(a, k) is not None})
    return s


def cmd_gen(a: argparse.Namespace) -> int:
    s = settings(a)
    puzzle = gen.build(a.key.encode(), a.secret.encode(), a.prefix.encode(), seed=a.seed, **s)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "tables.h").write_text(header.render(puzzle))
    (out / "crackme.c").write_text(header.render_source(puzzle))
    (out / "answer.json").write_text(json.dumps({
        "key": a.key, "secret": a.secret, "level": a.level, "seed": a.seed,
        "cipher": puzzle.cipher, "mix": puzzle.mix, "bit_order": puzzle.bit_order,
        "decoy_depth": s["decoy_depth"], "extra_live": s["extra_live"], "nodes": len(puzzle.nodes),
    }, indent=2) + "\n")
    n_live = 1 + s["extra_live"]
    print(f"[+] {a.level or 'custom'}: {puzzle.cipher}, mix {puzzle.mix}, {puzzle.bit_order} bits, "
          f"{len(puzzle.nodes)} nodes, {puzzle.nbits} steps, {n_live} live path{'s' if n_live > 1 else ''} -> {out}/")
    print("[!] tables.h and answer.json give the solution away: ship only the binary")

    if a.build:
        return do_build(out, a)
    print(f"    build later: python3 -m pathlock build {out}")
    return 0


def build_options(a: argparse.Namespace) -> build.BuildOptions:
    return build.BuildOptions(cc=a.cc, opt=a.opt, strip=not a.no_strip, pie=a.pie,
                              static=a.static, extra=tuple(a.cflag or ()))


def do_build(out: Path, a: argparse.Namespace) -> int:
    o = build_options(a)
    for cmd in build.command(out / "crackme.c", out / "crackme", o):
        print("    $ " + " ".join(cmd))
    binary = build.compile_crackme(out, o)
    print(f"[+] built {binary}")
    info = build.describe(binary)
    if info:
        print(f"    {info}")
    return 0


def cmd_build(a: argparse.Namespace) -> int:
    out = Path(a.dir)
    if not (out / "crackme.c").exists():
        raise ValueError(f"{out}/crackme.c not found (run pathlock gen first)")
    return do_build(out, a)


def cmd_solve(a: argparse.Namespace) -> int:
    puzzle = header.parse(Path(a.tables).read_text())
    print(f"[+] cipher: {puzzle.cipher}, mix: {puzzle.mix}, bit order: {puzzle.bit_order}, live paths: {puzzle.count_live()}")
    ok = 0
    for key in puzzle.live_paths(limit=a.limit):
        plain = puzzle.decrypt(key).split(b"\0", 1)[0]
        good = plain.startswith(puzzle.prefix)
        ok += good
        shown = repr(plain) if good else "(wrong key: prefix mismatch)"
        print(f"    {key!r} -> {shown}")
    return 0 if ok else 1


def cmd_list(_: argparse.Namespace) -> int:
    print("ciphers (--cipher):")
    for name in ciphers.NAMES:
        doc = (ciphers.get(name).__doc__ or "").strip().splitlines()[0]
        print(f"  {name:13} {doc}")
    print("mixes (--mix):")
    for name in mixes.NAMES:
        print(f"  {name:13} {mixes.SIGNATURES[name]}")
    print("levels (--level):")
    for name, lv in gen.LEVELS.items():
        print(f"  {name:13} " + ", ".join(f"{k}={v}" for k, v in lv.items()))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pathlock", description=__doc__)
    ap.add_argument("--version", action="version", version=f"pathlock {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    bo = argparse.ArgumentParser(add_help=False)
    bg = bo.add_argument_group("build options")
    bg.add_argument("--cc", help="C compiler (default: cc or gcc), e.g. x86_64-linux-gnu-gcc")
    bg.add_argument("--opt", default="2", choices=build.OPT_LEVELS, help="optimisation -O level (default: 2)")
    bg.add_argument("--no-strip", action="store_true", help="keep the symbol table (function names)")
    pie = bg.add_mutually_exclusive_group()
    pie.add_argument("--pie", dest="pie", action="store_true", default=None, help="force PIE (ASLR)")
    pie.add_argument("--no-pie", dest="pie", action="store_false", help="fixed load address")
    bg.add_argument("--static", action="store_true", help="link libc statically (Linux)")
    bg.add_argument("--cflag", action="append", metavar="FLAG",
                    help="extra compiler flag, repeatable (e.g. --cflag=-m32)")

    g = sub.add_parser("gen", parents=[bo], help="generate a crackme (tables.h + crackme.c)")
    g.add_argument("--key", required=True, help="the answer: printable ASCII, 1..64 chars")
    g.add_argument("--secret", required=True, help="text revealed by the right key")
    g.add_argument("--prefix", default="FLAG{", help="known start of the secret (default: FLAG{)")
    g.add_argument("--level", choices=list(gen.LEVELS),
                   help="difficulty preset; any flag below overrides it (see: pathlock list)")
    g.add_argument("--cipher", choices=[*ciphers.NAMES, "random"],
                   help="cipher that locks the secret (default: chacha20)")
    g.add_argument("--mix", choices=[*mixes.NAMES, "random"],
                   help="how each node is folded into the key (default: rotl-add)")
    g.add_argument("--bit-order", choices=["lsb", "msb", "shuffle"],
                   help="order the key bits steer the walk (default: lsb)")
    g.add_argument("--decoy-depth", type=int,
                   help="max length of dead branches behind unused doors (default: 6, 0 = none)")
    g.add_argument("--extra-live", type=int,
                   help="fake keys that survive the tree but do not decrypt (default: 0)")
    g.add_argument("--nodes", type=int, help="pad the tree with filler nodes (default: 0)")
    g.add_argument("--seed", type=int, help="reproducible output")
    g.add_argument("--out", default="out", help="output directory (default: out)")
    g.add_argument("--build", action="store_true", help="also compile (see build options)")
    g.set_defaults(func=cmd_gen)

    s = sub.add_parser("solve", help="reference solver: find the key from a tables.h")
    s.add_argument("tables", help="path to a generated tables.h")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(func=cmd_solve)

    b = sub.add_parser("build", parents=[bo], help="(re)compile a generated directory")
    b.add_argument("dir", help="directory made by pathlock gen")
    b.set_defaults(func=cmd_build)

    c = sub.add_parser("list", help="list ciphers, mixes and levels")
    c.set_defaults(func=cmd_list)

    a = ap.parse_args(argv)
    try:
        return a.func(a)
    except ValueError as e:
        ap.error(str(e))
        return 2
    except subprocess.CalledProcessError as e:
        print(f"[-] command failed ({e.returncode}): {' '.join(e.cmd)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
