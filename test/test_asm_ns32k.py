#!/usr/bin/env python3
"""
Verification of tools/asm/ns32k.py against official National Semiconductor
Series 32000 Instruction Set Reference Manual (Chapter 5) binary encodings
(MIT License).
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from tools.asm.ns32k import Ns32kAssembler

# Official NSC manual Chapter 5 encoding vectors across Formats 0..14
VECTORS = [
    ("addqb -8, r0",                "0c04"),
    ("absf f0, f2",                 "beb500"),
    ("addr 4(fp), r0",              "27c004"),
    ("adjspd -4(fp)",               "7fc57c"),
    ("andb r0, r1",                 "6800"),
    ("bicb r0, 3(sb)",              "880603"),
    ("bicpsrb 0xa2",                "7ca1a2"),
    ("bispsrb 0xa2",                "7ca3a2"),
    ("bpt",                         "f2"),
    ("br *+0",                      "ea00"),
    ("cinv [a,d,i], r3",            "1ea71b"),
    ("cinv [i], r3",                "1e2719"),
    ("cmpf f0, f2",                 "be8900"),
    ("comb r0, -4(fp)",             "4e34067c"),
    ("cvtp r0, 32(sb), r2",         "6e83d020"),
    ("deiw r2, r0",                 "ce2d10"),
    ("dia",                         "c2"),
    ("dotl f2, f3",                 "fecc10"),
    ("dotf f2, f3",                 "fecd10"),
    ("flag",                        "d2"),
    ("insw r0, r2, 0(r1), 7",       "ae41120007"),
    ("jsr 0(4(sb))",                "7f960400"),
    ("jump 0(-8(fp))",              "7f827800"),
    ("jump @0x10000008",            "7faad0000008"),
    ("lfsr r0",                     "3e0f00"),
    ("logbl f3, f2",                "fe9418"),
    ("logbf f3, f2",                "fe9518"),
    ("movf f0, 8(sb)",              "be850608"),
    ("movd r0, 8(sb)",              "970608"),
    ("movfl 8(sb), f0",             "3e1bd008"),
    ("movmw 10(r0), 16(r1), 4",     "ce41420a1006"),
    ("movqd 7, r0",                 "df03"),
    ("movqw 7, tos",                "ddbb"),
    ("movst",                       "0e8000"),
    ("movsub 5(sp), 9(sb)",         "ae8cce0509"),
    ("movusb 9(sb), 5(sp)",         "ae5cd60905"),
    ("negf f0, f2",                 "be9500"),
    ("nop",                         "a2"),
    ("orb -6(fp), 11(sb)",          "98c67a0b"),
    ("polyf f2, f3",                "fec910"),
    ("rdval 512(r0)",               "1e03408200"),
    ("restore [r0, r2, r7]",        "72a1"),
    ("rett 16",                     "4210"),
    ("save [r0, r2, r7]",           "6285"),
    ("scalbl f3, f2",               "fe9018"),
    ("scalbf f3, f2",               "fe9118"),
    ("sfsr tos",                    "3ef705"),
    ("svc",                         "e2"),
    ("wait",                        "b2"),
    ("wrval 512(r0)",               "1e07408200"),
    ("xorb -8(fp), -4(fp)",         "38c6787c"),
]


def main() -> int:
    fails = 0
    for insn, exp in VECTORS:
        asm = Ns32kAssembler()
        asm.add_source(f".text\n{insn}\n")
        img = asm.assemble()
        got = img.listing[0].split()[1]
        if got != exp:
            print(f"MISMATCH: {insn!r}: got={got} exp={exp}", file=sys.stderr)
            fails += 1
    if fails:
        print(f"FAILED {fails}/{len(VECTORS)} NS32k assembler vectors", file=sys.stderr)
        return 1
    print(f"OK: {len(VECTORS)}/{len(VECTORS)} NS32000 instruction encodings match NSC manual.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
