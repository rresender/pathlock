"""Compile a generated crackme with the protections the author asks for.

Each option changes what the player sees when they open the binary:

  strip   removes the symbol table: no function names (derive_key, mix...), only addresses
  pie     position-independent: loaded at a random base (ASLR), addresses in the
          disassembler are offsets until the program runs
  static  libc linked in: no imports to guide the reverser, thousands of extra functions
  opt     -O0 keeps the C structure almost 1:1; -O2/-O3 inline and reorder; -Os compacts
"""
from __future__ import annotations

import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

OPT_LEVELS = ("0", "1", "2", "3", "s")


@dataclass
class BuildOptions:
    cc: str | None = None          # compiler; None = cc or gcc from PATH
    opt: str = "2"
    strip: bool = True
    pie: bool | None = None        # None = the compiler's default
    static: bool = False
    extra: tuple[str, ...] = ()    # extra flags, e.g. ("-m32",) or ("-fno-inline",)


def command(src: Path, binary: Path, o: BuildOptions, target_os: str | None = None) -> list[list[str]]:
    """The commands to run (compile, then maybe strip). Raises ValueError for impossible combos."""
    target_os = target_os or platform.system()          # "Linux", "Darwin", ...
    darwin = target_os == "Darwin"
    cc = o.cc or shutil.which("cc") or shutil.which("gcc")
    if not cc:
        raise ValueError("no C compiler found (install gcc or clang, or pass --cc)")
    if o.opt not in OPT_LEVELS:
        raise ValueError(f"--opt must be one of {', '.join(OPT_LEVELS)}")

    flags = [f"-O{o.opt}"]
    if o.static:
        if darwin:
            raise ValueError("macOS does not support fully static executables; drop --static")
        flags += ["-static-pie"] if o.pie else ["-static"]
    elif o.pie is True:
        flags += ["-fPIE", "-pie"] if not darwin else []      # always PIE on macOS
    elif o.pie is False:
        if darwin:
            raise ValueError("macOS (arm64) executables are always PIE; drop --no-pie")
        flags += ["-fno-pie", "-no-pie"]

    cmds = []
    if o.strip and not darwin:
        flags.append("-s")                                  # strip at link time
    cmds.append([cc, *flags, *o.extra, "-o", str(binary), str(src)])
    if o.strip and darwin:
        cmds.append(["strip", str(binary)])                 # macOS ld: -s is obsolete
    return cmds


def compile_crackme(out: Path, o: BuildOptions) -> Path:
    binary = out / "crackme"
    for cmd in command(out / "crackme.c", binary, o):
        subprocess.run(cmd, check=True)
    return binary


def describe(binary: Path) -> str:
    """One-line summary from `file`, if available."""
    if not shutil.which("file"):
        return ""
    r = subprocess.run(["file", "-b", str(binary)], capture_output=True, text=True)
    return r.stdout.strip()
