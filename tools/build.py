#!/usr/bin/env python3
"""
Build driver for opcode-gym (MIT License).

Zero external cross-compiler required: compiles core/harness.c with tools/minicc,
generates architecture test suites, assembles with tools/asm/<arch>.py, and
emits all standalone & user-mode targets in build/<arch>/.

Usage:
  python3 tools/build.py alpha
"""

from __future__ import annotations

import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from arch.alpha.gen_suite import build_alpha_suite
from tools.asm.alpha import AlphaAssembler
from tools.coverage import validate as validate_coverage
from tools.img.elf import EM_ALPHA, build_elf64
from tools.img.posix_c import emit_posix_c
from tools.minicc import compile_file


def build_alpha(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="alpha")
    suite_asm, manifest = build_alpha_suite()

    # Validate coverage.yaml against generated suite
    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("alpha", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("gxemul",     "rt/alpha/rt_gxemul.S",      0xfffffc0000010000, "elf64"),
        ("gxemul-pal", "rt/alpha/rt_gxemul_pal.S",  0xfffffc0000000000, "elf64"),
        ("linux",      "rt/alpha/rt_linux.S",       0x0000000120000000, "elf64"),
        ("posix",      "rt/alpha/rt_posix_entry.S", 0x0000000000000000, "posix_c"),
    ]

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = AlphaAssembler()
        # Runtime goes FIRST so .org vectors in rt_gxemul_pal.S sit at offset 0!
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "elf64":
            elf_bytes = build_elf64(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs64=img.relocs64,
                symbols=img.symbols,
                machine=EM_ALPHA,
                big_endian=False,
            )
            out_path = os.path.join(outdir, f"opcode-gym-alpha-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-alpha-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs64)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="alpha",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs64,
                ptr_bits=64,
                big_endian=False,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-alpha-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs64)} relocs)")


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: tools/build.py <alpha>")
        return 1
    arch = sys.argv[1]
    outdir = os.path.join(REPO_ROOT, "build", arch)
    if arch == "alpha":
        build_alpha(outdir)
        return 0
    print(f"unknown architecture: {arch}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
