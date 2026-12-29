#!/usr/bin/env python3
"""
Unit tests for tools/asm/m68k.py (MIT License).

Verifies exact Motorola 68000 / 68010 / 68020 / 68030 / 68040 / 68060 /
MC68881-68882 FPU binary encodings against Motorola M68000 Family PRM (1992).
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.asm.m68k import M68kAssembler


def _asm(src: str) -> bytes:
    a = M68kAssembler()
    a.add_source(".text\n" + src + "\n")
    return bytes(a.assemble().data)


CASES: list[tuple[str, str]] = [
    # ---- Base 68000 Data Movement ----
    ("moveq #42, d0",                         "702a"),
    ("moveq #-1, d7",                         "7eff"),
    ("move.b d1, d0",                         "1001"),
    ("move.w (a0)+, -(sp)",                   "3f18"),
    ("move.l #0x12345678, d3",                "263c 1234 5678"),
    ("move.l 16(a6), -8(a6)",                 "2d6e 0010 fff8"),
    ("movea.l #0xdeadbeef, a1",               "227c dead beef"),
    ("lea 12(a0,d1.l), a2",                   "45f0 180c"),
    ("lea -4(pc), a0",                        "41fa fffc"),
    ("pea (a5)",                              "4855"),
    ("movem.l d2-d5/a2-a4, -(sp)",            "48e7 3c38"),
    ("movem.l (sp)+, d2-d5/a2-a4",            "4cdf 1c3c"),
    ("movep.w 4(a0), d2",                     "0508 0004"),
    ("movep.l d3, 8(a1)",                     "07c9 0008"),
    ("exg d0, d7",                            "c147"),
    ("exg a0, a6",                            "c14e"),
    ("exg d2, a3",                            "c58b"),
    ("swap d4",                               "4844"),
    ("link.w a6, #-16",                       "4e56 fff0"),
    ("unlk a6",                               "4e5e"),

    # ---- Base 68000 Integer Arithmetic & BCD ----
    ("add.l d1, d0",                          "d081"),
    ("add.w d2, (a0)",                        "d550"),
    ("adda.l #12, sp",                        "dffc 0000 000c"),
    ("addi.l #0x100, d0",                     "0680 0000 0100"),
    ("addq.l #8, a7",                         "508f"),
    ("addx.l d1, d0",                         "d181"),
    ("addx.b -(a1), -(a0)",                   "d109"),
    ("sub.b d3, d2",                          "9403"),
    ("suba.w #4, a1",                         "92fc 0004"),
    ("subi.w #0x1234, d5",                    "0445 1234"),
    ("subq.w #1, d0",                         "5340"),
    ("subx.l d2, d1",                         "9382"),
    ("cmp.l d1, d0",                          "b081"),
    ("cmpa.l a1, a0",                         "b1c9"),
    ("cmpi.b #0x7f, d0",                      "0c00 007f"),
    ("cmpm.w (a1)+, (a0)+",                   "b149"),
    ("clr.l d0",                              "4280"),
    ("neg.w d1",                              "4441"),
    ("negx.l d2",                             "4082"),
    ("tst.b (a0)",                            "4a10"),
    ("ext.w d0",                              "4880"),
    ("ext.l d0",                              "48c0"),
    ("mulu.w d1, d0",                         "c0c1"),
    ("muls.w #10, d2",                        "c5fc 000a"),
    ("divu.w d1, d0",                         "80c1"),
    ("divs.w (a0), d3",                       "87d0"),
    ("abcd d1, d0",                           "c101"),
    ("abcd -(a1), -(a0)",                     "c109"),
    ("sbcd d2, d1",                           "8302"),
    ("nbcd d0",                               "4800"),

    # ---- Logic, Shifts, Rotates, Bits ----
    ("and.l d1, d0",                          "c081"),
    ("andi.w #0x00ff, d0",                    "0240 00ff"),
    ("andi #0x1f, ccr",                       "023c 001f"),
    ("ori #0x0700, sr",                       "007c 0700"),
    ("eori #0x01, ccr",                       "0a3c 0001"),
    ("or.b d2, d1",                           "8202"),
    ("eor.l d1, d0",                          "b380"),
    ("not.l d3",                              "4683"),
    ("asl.l #3, d0",                          "e780"),
    ("asr.w d1, d2",                          "e262"),
    ("lsl.l #8, d4",                          "e18c"),
    ("lsr.l d2, d3",                          "e4ab"),
    ("rol.w #1, d5",                          "e35d"),
    ("ror.b d0, d1",                          "e039"),
    ("roxl.l #2, d0",                         "e590"),
    ("roxr.w (a0)",                           "e4d0"),
    ("btst #7, d0",                           "0800 0007"),
    ("bchg d1, (a0)",                         "0350"),
    ("bclr #0, d2",                           "0882 0000"),
    ("bset d3, d4",                           "07c4"),

    # ---- Control & System ----
    ("nop",                                   "4e71"),
    ("rts",                                   "4e75"),
    ("rte",                                   "4e73"),
    ("rtr",                                   "4e77"),
    ("trap #0",                               "4e40"),
    ("trapv",                                 "4e76"),
    ("illegal",                               "4afc"),
    ("tas (a0)",                              "4ad0"),
    ("chk.w d1, d0",                          "4181"),
    ("seq d0",                                "57c0"),
    ("sne (a0)",                              "56d0"),
    ("jmp (a0)",                              "4ed0"),
    ("jsr (a1)",                              "4e91"),
    ("move sr, d0",                           "40c0"),
    ("move d0, ccr",                          "44c0"),
    ("move #0x2700, sr",                      "46fc 2700"),
    ("move usp, a0",                          "4e68"),
    ("move a1, usp",                          "4e61"),
    ("stop #0x2000",                          "4e72 2000"),
    ("reset",                                 "4e70"),

    # ---- MC68010 Extensions ----
    ("move ccr, d0",                          "42c0"),
    ("rtd #8",                                "4e74 0008"),
    ("bkpt #3",                               "484b"),
    ("movec vbr, d0",                         "4e7a 0801"),
    ("movec a0, vbr",                         "4e7b 8801"),
    ("movec pcr, d1",                         "4e7a 1808"),
    ("moves.l d0, (a1)",                      "0e91 0800"),
    ("moves.b (a0), d2",                      "0e10 2000"),

    # ---- MC68020 / MC68030 Extensions ----
    ("extb.l d0",                             "49c0"),
    ("link.l a6, #-0x10000",                  "480e ffff 0000"),
    ("mulu.l d1, d0",                         "4c01 0000"),
    ("muls.l d2, d1:d0",                      "4c02 0c01"),
    ("divu.l d2, d0",                         "4c42 0000"),
    ("divul.l d2, d1:d0",                     "4c42 0001"),
    ("divs.l d2, d1:d0",                      "4c42 0c01"),
    ("divsl.l d2, d1:d0",                     "4c42 0801"),
    ("bftst d0{#4:#8}",                       "e8c0 0108"),
    ("bfextu d0{#8:#12}, d1",                 "e9c0 120c"),
    ("bfexts (a0){d1:d2}, d3",                "ebd0 3862"),
    ("bfchg d0{#0:#32}",                      "eac0 0000"),
    ("bfclr d0{#1:#3}",                       "ecc0 0043"),
    ("bfffo d0{#0:#32}, d1",                  "edc0 1000"),
    ("bfset d0{#28:#4}",                      "eec0 0704"),
    ("bfins d1, d0{#4:#8}",                   "efc0 1108"),
    ("cas.l d0, d1, (a0)",                    "0ed0 0040"),
    ("cas2.l d0:d1, d2:d3, (a0):(a1)",        "0efc 8080 90c1"),
    ("chk2.l (a0), d0",                       "04d0 0800"),
    ("cmp2.w (a0), a1",                       "02d0 9000"),
    ("pack d0, d1, #0",                       "8340 0000"),
    ("unpk d1, d0, #0x3030",                  "8181 3030"),
    ("trapmi",                                "5bfc"),
    ("trapeq.w #0x1234",                      "57fa 1234"),
    ("lea (0,a0,d1.l*4), a2",                 "45f0 1c00"),
    ("move.l ([8,a0,d1.l*4],16), d0",         "2030 1d22 0008 0010"),
    ("move.l ([4,a0],d2.l*2,12), d1",         "2230 2b26 0004 000c"),

    # ---- MC68040 / MC68060 Extensions ----
    ("move16 (a0)+, (a1)+",                   "f620 9000"),
    ("cinva bc",                              "f4d8"),
    ("cpushl dc, (a0)",                       "f468"),

    # ---- MC68881 / MC68882 / 68040 FPU ----
    ("fnop",                                  "f280 0000"),
    ("fmove.l #1, fp0",                       "f23c 4000 0000 0001"),
    ("fmove.l fp0, d0",                       "f200 6000"),
    ("fmove.d (a0), fp1",                     "f210 5480"),
    ("fmove.d fp1, (a0)",                     "f210 7480"),
    ("fmove.x fp0, fp2",                      "f200 0100"),
    ("fadd.x fp1, fp0",                       "f200 0422"),
    ("fsub.d (a0), fp2",                      "f210 5528"),
    ("fmul.s d0, fp3",                        "f200 45a3"),
    ("fdiv.x fp2, fp1",                       "f200 08a0"),
    ("fsqrt.x fp0, fp1",                      "f200 0084"),
    ("fabs.x fp2",                            "f200 0918"),
    ("fneg.x fp1, fp0",                       "f200 041a"),
    ("fcmp.x fp1, fp0",                       "f200 0438"),
    ("ftst.x fp0",                            "f200 003a"),
    ("fmod.x fp1, fp0",                       "f200 0421"),
    ("frem.x fp1, fp0",                       "f200 0425"),
    ("fscale.l #3, fp0",                      "f23c 4026 0000 0003"),
    ("fgetexp.x fp0, fp1",                    "f200 009e"),
    ("fgetman.x fp0, fp2",                    "f200 011f"),
    ("fintrz.x fp0, fp1",                     "f200 0083"),
    ("fmovecr #0x00, fp0",                    "f200 5c00"),
    ("fmovecr #0x32, fp1",                    "f200 5c80".replace("5c80", "5cb2")),
    ("fsin.x fp0, fp1",                       "f200 008e"),
    ("fsincos.x fp0, fp2:fp1",                "f200 00b2"),
    ("fmove.l d0, fpcr",                      "f200 9000"),
    ("fmove.l fpsr, d1",                      "f201 a800"),
    ("fmove.l fpiar, (a0)",                   "f210 a400"),
    ("fseq d0",                               "f240 0001"),
    ("fsave -(sp)",                           "f327"),
    ("frestore (sp)+",                        "f35f"),
    ("fdadd.x fp1, fp0",                      "f200 0466"),
    ("fsmul.x fp2, fp1",                      "f200 08e3"),
    ("fmovem.x fp0-fp2, -(sp)",               "f227 e007"),
    ("fmovem.x (sp)+, fp0-fp2",               "f21f d0e0"),
]


def test_branches() -> None:
    src = """
    start:
        bra.s fwd
        nop
    fwd:
        beq.w start
        bsr.l fwd
        dbf d0, start
        fbeq.w start
        fbne.l fwd
    """
    got = _asm(src)
    # 0x00: bra.s +2 -> 6002
    # 0x02: nop -> 4e71
    # 0x04: beq.w (0 - 6 = -6 = fffa) -> 6700 fffa
    # 0x08: bsr.l (4 - 10 = -6 = fffffffa) -> 61ff ffff fffa
    # 0x0e: dbf d0, (0 - 16 = -16 = fff0) -> 51c8 fff0
    # 0x12: fbeq.w (0 - 20 = -20 = ffec) -> f281 ffec
    # 0x16: fbne.l (4 - 24 = -20 = ffffffec) -> f2ce ffff ffec
    exp = bytes.fromhex("6002 4e71 6700 fffa 61ff ffff fffa 51c8 fff0 f281 ffec f2ce ffff ffec")
    assert got == exp, f"branch mismatch:\n  got: {got.hex()}\n  exp: {exp.hex()}"


def main() -> int:
    fails = 0
    for insn, exp_hex in CASES:
        exp = bytes.fromhex(exp_hex)
        try:
            got = _asm(insn)
        except Exception as e:
            print(f"FAIL {insn!r}: exception {e}")
            fails += 1
            continue
        if got != exp:
            print(f"FAIL {insn!r}: got={got.hex()} exp={exp.hex()}")
            fails += 1
    try:
        test_branches()
    except AssertionError as e:
        print(f"FAIL branches: {e}")
        fails += 1

    total = len(CASES) + 1
    if fails:
        print(f"\n{fails}/{total} FAILED")
        return 1
    print(f"m68k assembler tests: {total}/{total} PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
