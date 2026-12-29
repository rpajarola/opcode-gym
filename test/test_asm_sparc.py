#!/usr/bin/env python3
"""
Verification of tools/asm/sparc.py encodings against SPARC V7, V8, and V9
Architecture Manual bit-field tables (MIT License).
"""

from __future__ import annotations

import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from tools.asm.sparc import SparcAssembler

# (instruction, expected 32-bit big-endian machine word from SPARC V7/V8/V9 manuals)
VECTORS = [
    ("nop",                          0x01000000),
    ("sethi 0x123456, %g1",          0x03123456),
    ("add %o0, %o1, %o2",            0x94020009),
    ("add %g1, -1, %g2",             0x84007fff),
    ("addcc %l0, %l1, %l2",          0xa4840011),
    ("addx %i0, %i1, %i2",           0xb4460019),
    ("subcc %o0, 42, %g0",           0x80a2202a),
    ("cmp %o0, 42",                  0x80a2202a),
    ("subxcc %o0, %o1, %o2",         0x94e20009),
    ("and %g1, %g2, %g3",            0x86084002),
    ("andn %g1, %g2, %g3",           0x86284002),
    ("or %g0, 5, %o0",               0x90102005),
    ("mov 5, %o0",                   0x90102005),
    ("orn %g1, %g2, %g3",            0x86304002),
    ("xor %g1, %g2, %g3",            0x86184002),
    ("xnor %g1, %g0, %g1",           0x82384000),
    ("not %g1",                      0x82384000),
    ("sll %o0, 3, %o1",              0x932a2003),
    ("srl %o0, %o1, %o2",            0x95320009),
    ("sra %o0, 31, %o1",             0x933a201f),
    ("mulscc %l0, %l1, %l0",         0xa1240011),
    ("taddcc %o0, %o1, %o2",         0x95020009),
    ("tsubcc %o0, %o1, %o2",         0x950a0009),
    ("taddcctv %o0, %o1, %o2",       0x95120009),
    ("tsubcctv %o0, %o1, %o2",       0x951a0009),
    # SPARC V8
    ("umul %o0, %o1, %o2",           0x94520009),
    ("smul %o0, %o1, %o2",           0x945a0009),
    ("umulcc %o0, %o1, %o2",         0x94d20009),
    ("smulcc %o0, %o1, %o2",         0x94da0009),
    ("udiv %o0, %o1, %o2",           0x94720009),
    ("sdiv %o0, %o1, %o2",           0x947a0009),
    ("udivcc %o0, %o1, %o2",         0x94f20009),
    ("sdivcc %o0, %o1, %o2",         0x94fa0009),
    ("swap [%o0], %o1",              0xd27a2000),
    ("stbar",                        0x8143c000),
    # Loads / Stores / Atomics / ASI
    ("ld [%sp + 64], %o0",           0xd003a040),
    ("ldub [%o0 + %o1], %o2",        0xd40a0009),
    ("ldsb [%o0 - 4], %o2",          0xd44a3ffc),
    ("lduh [%o0 + 2], %o2",          0xd4122002),
    ("ldsh [%o0], %o2",              0xd4522000),
    ("ldd [%o0], %o2",               0xd41a2000),
    ("st %o0, [%sp + 64]",           0xd023a040),
    ("stb %o0, [%o1]",               0xd02a6000),
    ("sth %o0, [%o1 + 2]",           0xd0326002),
    ("std %o0, [%o2]",               0xd03aa000),
    ("ldstub [%o0], %o1",            0xd26a2000),
    ("lda [%o0] 2, %o1",             0xd2820040),
    ("sta %o1, [%o0] 4",             0xd2a20080),
    # Control / Windows / System
    ("save %sp, -96, %sp",           0x9de3bfa0),
    ("restore",                      0x81e80000),
    ("ret",                          0x81c7e008),
    ("retl",                         0x81c3e008),
    ("jmpl %o0 + 0, %o7",            0x9fc22000),
    ("rett %l2",                     0x81cca000),
    ("ta 0x10",                      0x91d02010),
    ("rd %y, %o0",                   0x91400000),
    ("wr %o0, 0, %y",                0x81822000),
    ("rd %psr, %o0",                 0x91480000),
    ("wr %o0, 0, %psr",              0x818a2000),
    ("rd %wim, %o0",                 0x91500000),
    ("wr %o0, 0, %wim",              0x81922000),
    ("rd %tbr, %o0",                 0x91580000),
    ("wr %o0, 0, %tbr",              0x819a2000),
    ("ba .",                         0x10800000),
    ("be,a .",                       0x22800000),
    ("fbe .",                        0x13800000),
    ("call .",                       0x40000000),
    # FPU V7/V8
    ("ld [%o0], %f0",                0xc1022000),
    ("ldd [%o0], %f2",               0xc51a2000),
    ("st %f0, [%o0]",                0xc1222000),
    ("std %f2, [%o0]",               0xc53a2000),
    ("ld [%o0], %fsr",               0xc10a2000),
    ("st %fsr, [%o0]",               0xc12a2000),
    ("fadds %f0, %f1, %f2",          0x85a00821),
    ("faddd %f0, %f2, %f4",          0x89a00842),
    ("fsubs %f0, %f1, %f2",          0x85a008a1),
    ("fmuld %f0, %f2, %f4",          0x89a00942),
    ("fdivd %f0, %f2, %f4",          0x89a009c2),
    ("fsmuld %f0, %f1, %f2",         0x85a00d21),
    ("fsqrts %f0, %f2",              0x85a00520),
    ("fsqrtd %f0, %f2",              0x85a00540),
    ("fmovs %f0, %f1",               0x83a00020),
    ("fnegs %f0, %f1",               0x83a000a0),
    ("fabss %f0, %f1",               0x83a00120),
    ("fitod %f0, %f2",               0x85a01900),
    ("fdtoi %f0, %f2",               0x85a01a40),
    ("fcmps %f0, %f1",               0x81a80a21),
    ("fcmpd %f0, %f2",               0x81a80a42),
    # SPARC V9 (V8+)
    ("mulx %o0, %o1, %o2",           0x944a0009),
    ("udivx %o0, %o1, %o2",          0x946a0009),
    ("sdivx %o0, %o1, %o2",          0x956a0009),
    ("sllx %o0, 40, %o1",            0x932a3028),
    ("srlx %o0, 32, %o1",            0x93323020),
    ("srax %o0, 32, %o1",            0x933a3020),
    ("ldx [%o0], %o1",               0xd25a2000),
    ("stx %o1, [%o0]",               0xd2722000),
    ("ldsw [%o0], %o1",              0xd2422000),
    ("popc %o0, %o1",                0x93700008),
    ("flushw",                       0x81580000),
    ("rd %ccr, %o0",                 0x91408000),
    ("wr %o0, 0, %ccr",              0x85822000),
    ("cas [%o0], %o1, %o2",          0xd5e21009),
    ("move %icc, 7, %o0",            0x91646007),
    ("movrz %o0, 9, %o1",            0x937a2409),
    ("brz %o0, .",                   0x02ca0000),
    ("be,pt %xcc, .",                0x02680000),
    ("fmovse %icc, %f0, %f2",        0x85a86020),
    ("fstox %f0, %f2",               0x85a01020),
    ("fxtod %f0, %f2",               0x85a01100),
    # SPARClite & LEON3
    ("divscc %o0, %o1, %o2",         0x94ea0009),
    ("scan %o0, %o1, %o2",           0x95620009),
    ("casa [%g1] 10, %g0, %g0",      0xc1e04140),
    # V9 CASX & extra ASRs
    ("casx [%o0], %o1, %o2",         0xd5f21009),
    ("rd %tick, %o0",                0x91410000),
    ("rd %gsr, %o0",                 0x9144c000),
    ("wr %o0, 0, %gsr",              0xa7822000),
    # 128-bit Quad FPU
    ("faddq %f0, %f4, %f8",          0x91a00864),
    ("fmulq %f0, %f4, %f8",          0x91a00964),
    ("fsqrtq %f0, %f4",              0x89a00560),
    ("fdtoq %f0, %f4",               0x89a019c0),
    ("fqtod %f0, %f4",               0x89a01960),
    ("fcmpq %f0, %f4",               0x81a80a64),
    # UltraSPARC VIS 1 & VIS 2
    ("fzero %f0",                    0x81b00c00),
    ("fone %f2",                     0x85b00fc0),
    ("fpadd16 %f0, %f2, %f4",        0x89b00a02),
    ("fpsub32 %f0, %f2, %f4",        0x89b00ac2),
    ("fand %f0, %f2, %f4",           0x89b00e02),
    ("alignaddr %o0, %o1, %o2",      0x95b20309),
    ("faligndata %f0, %f2, %f4",     0x89b00902),
    ("fcmpgt16 %f0, %f2, %o0",       0x91b00502),
    ("pdist %f0, %f2, %f4",          0x89b007c2),
    ("bmask %o0, %o1, %o2",          0x95b20329),
    ("bshuffle %f0, %f2, %f4",       0x89b00982),
    ("edge8n %o0, %o1, %o2",         0x95b20029),
]


def main() -> int:
    fails = 0
    for insn, exp in VECTORS:
        a = SparcAssembler()
        a.add_source(".text\n\t" + insn + "\n")
        img = a.assemble()
        (got,) = struct.unpack(">I", img.data[:4])
        if got != exp:
            print(f"MISMATCH: {insn:28s} got=0x{got:08x} exp=0x{exp:08x}", file=sys.stderr)
            fails += 1
    if fails:
        print(f"FAILED {fails}/{len(VECTORS)} SPARC encodings", file=sys.stderr)
        return 1
    print(f"OK: {len(VECTORS)}/{len(VECTORS)} SPARC V7/V8/V9 encodings match manual.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
