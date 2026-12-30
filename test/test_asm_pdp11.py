#!/usr/bin/env python3
"""
Verify tools/asm/pdp11.py instruction encodings bit-for-bit against the
DEC PDP-11 Architecture Handbook (EB-23657-18, 1983).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.asm.pdp11 import PDP11Assembler

# (asm_line, expected_16bit_words_tuple) verified directly against EB-23657-18
VECTORS = [
    # Zero-operand & System
    ("halt",                (0o000000,)),
    ("wait",                (0o000001,)),
    ("rti",                 (0o000002,)),
    ("bpt",                 (0o000003,)),
    ("iot",                 (0o000004,)),
    ("reset",               (0o000005,)),
    ("rtt",                 (0o000006,)),
    ("mfpt",                (0o000007,)),
    ("nop",                 (0o000240,)),
    ("clc",                 (0o000241,)),
    ("clv",                 (0o000242,)),
    ("clz",                 (0o000244,)),
    ("cln",                 (0o000250,)),
    ("ccc",                 (0o000257,)),
    ("sec",                 (0o000261,)),
    ("sev",                 (0o000262,)),
    ("sez",                 (0o000264,)),
    ("sen",                 (0o000270,)),
    ("scc",                 (0o000277,)),
    ("rts pc",              (0o000207,)),
    ("rts r5",              (0o000205,)),
    ("return",              (0o000207,)),
    ("spl 7",               (0o000237,)),
    ("emt 0o12",            (0o104012,)),
    ("trap 0o34",           (0o104434,)),
    ("mark 3",              (0o006403,)),
    # Addressing modes 0..7 on MOV
    ("mov r1, r2",          (0o010102,)),
    ("mov (r1), (r2)",      (0o011112,)),
    ("mov @r1, @r2",        (0o011112,)),
    ("mov (r1)+, -(r2)",    (0o012142,)),
    ("mov @(r1)+, @-(r2)",  (0o013152,)),
    ("mov 0x1234(r1), r2",  (0o016102, 0x1234)),
    ("mov @4(r5), -2(sp)",  (0o017566, 0x0004, 0xfffe)),
    ("mov #0x55aa, r0",     (0o012700, 0x55aa)),
    ("mov @#0o177564, r1",  (0o013701, 0o177564)),
    ("mov r0, @#0o177566",  (0o010037, 0o177566)),
    ("mov #1, @#0x0204",    (0o012737, 0x0001, 0x0204)),
    # All Double-Operand opcodes
    ("movb r0, r1",         (0o110001,)),
    ("cmp r2, r3",          (0o020203,)),
    ("cmpb (r0)+, (r1)+",   (0o122021,)),
    ("bit #0x80, r0",       (0o032700, 0x0080)),
    ("bitb #1, (r2)",       (0o132712, 0x0001)),
    ("bic r1, r2",          (0o040102,)),
    ("bicb #0xf0, r0",      (0o142700, 0x00f0)),
    ("bis r3, r4",          (0o050304,)),
    ("bisb r1, (r2)+",      (0o150122,)),
    ("add r0, r1",          (0o060001,)),
    ("sub r2, r3",          (0o160203,)),
    # Single-Operand opcodes
    ("jmp (r0)",            (0o000110,)),
    ("jmp @#0x0400",        (0o000137, 0x0400)),
    ("swab r0",             (0o000300,)),
    ("clr r1",              (0o005001,)),
    ("clrb (r2)",           (0o105012,)),
    ("com r3",              (0o005103,)),
    ("comb r3",             (0o105103,)),
    ("inc r0",              (0o005200,)),
    ("incb r0",             (0o105200,)),
    ("dec sp",              (0o005306,)),
    ("decb (r1)+",          (0o105321,)),
    ("neg r4",              (0o005404,)),
    ("negb r4",             (0o105404,)),
    ("adc r2",              (0o005502,)),
    ("adcb r2",             (0o105502,)),
    ("sbc r2",              (0o005602,)),
    ("sbcb r2",             (0o105602,)),
    ("tst (sp)+",           (0o005726,)),
    ("tstb @#0o177564",     (0o105737, 0o177564)),
    ("ror r0",              (0o006000,)),
    ("rorb r0",             (0o106000,)),
    ("rol r1",              (0o006101,)),
    ("rolb r1",             (0o106101,)),
    ("asr r2",              (0o006202,)),
    ("asrb r2",             (0o106202,)),
    ("asl r3",              (0o006303,)),
    ("aslb r3",             (0o106303,)),
    ("mfpi (sp)",           (0o006516,)),
    ("mtpi (sp)+",          (0o006626,)),
    ("sxt r0",              (0o006700,)),
    ("csm (r1)",            (0o007011,)),
    ("tstset (r2)",         (0o007212,)),
    ("wrtlck (r3)",         (0o007313,)),
    ("mtps #0o340",         (0o106427, 0o340)),
    ("mfps r0",             (0o106700,)),
    ("mfpd (sp)",           (0o106516,)),
    ("mtpd (sp)+",          (0o106626,)),
    # JSR, Branches (self-relative: disp = -1 -> 0xff), SOB
    ("jsr pc, (r0)",        (0o004710,)),
    ("jsr r5, @#0x1000",    (0o004537, 0x1000)),
    ("call @#0x1000",       (0o004737, 0x1000)),
    ("br .",                (0o000777,)),
    ("bne .",               (0o001377,)),
    ("beq .",               (0o001777,)),
    ("bge .",               (0o002377,)),
    ("blt .",               (0o002777,)),
    ("bgt .",               (0o003377,)),
    ("ble .",               (0o003777,)),
    ("bpl .",               (0o100377,)),
    ("bmi .",               (0o100777,)),
    ("bhi .",               (0o101377,)),
    ("blos .",              (0o101777,)),
    ("bvc .",               (0o102377,)),
    ("bvs .",               (0o102777,)),
    ("bcc .",               (0o103377,)),
    ("bhis .",              (0o103377,)),
    ("bcs .",               (0o103777,)),
    ("blo .",               (0o103777,)),
    ("sob r1, .",           (0o077101,)),
    # EIS & LEIS
    ("mul r2, r0",          (0o070002,)),
    ("mul #10, r2",         (0o070227, 10)),
    ("div r3, r0",          (0o071003,)),
    ("ash #4, r1",          (0o072127, 4)),
    ("ashc #-2, r2",        (0o073227, 0xfffe)),
    ("xor r1, r2",          (0o074102,)),
    # FIS
    ("fadd r0",             (0o075000,)),
    ("fsub r1",             (0o075011,)),
    ("fmul r2",             (0o075022,)),
    ("fdiv r3",             (0o075033,)),
    # FP11
    ("cfcc",                (0o170000,)),
    ("setf",                (0o170001,)),
    ("seti",                (0o170002,)),
    ("setd",                (0o170011,)),
    ("setl",                (0o170012,)),
    ("ldfps #0",            (0o170127, 0)),
    ("stfps r0",            (0o170200,)),
    ("clrf ac0",            (0o170400,)),
    ("tstf ac1",            (0o170501,)),
    ("absf ac2",            (0o170602,)),
    ("negf ac3",            (0o170703,)),
    ("ldf (r0), ac0",       (0o172410,)),
    ("stf ac0, (r1)",       (0o174011,)),
    ("addf ac1, ac0",       (0o172001,)),
    ("subf ac2, ac1",       (0o173102,)),
    ("mulf ac3, ac0",       (0o171003,)),
    ("divf ac1, ac2",       (0o174601,)),
    ("cmpf ac1, ac0",       (0o173401,)),
    ("ldcif r0, ac0",       (0o177000,)),
    ("stcfi ac0, r1",       (0o175401,)),
]


def main() -> int:
    fails = 0
    for ins, exp in VECTORS:
        asm = PDP11Assembler()
        asm.add_source(".text\n\t" + ins + "\n")
        img = asm.assemble()
        got = tuple(
            struct.unpack_from("<H", img.data, i * 2)[0]
            for i in range(len(img.data) // 2)
        )
        if got != exp:
            g_str = ", ".join(f"{w:06o}" for w in got)
            e_str = ", ".join(f"{w:06o}" for w in exp)
            print(f"FAIL {ins!r}: got=({g_str}) exp=({e_str})")
            fails += 1
    # Verify PC-relative addressing
    asm = PDP11Assembler()
    asm.add_source(".text\n\tmov label, r0\nlabel:\n\t.word 0x1234\n")
    img = asm.assemble(base_addr=0x0200)
    w0, w1, w2 = struct.unpack_from("<HHH", img.data, 0)
    if (w0, w1, w2) != (0o016700, 0x0000, 0x1234):
        print(f"FAIL PC-rel: got=({w0:06o}, 0x{w1:04x}, 0x{w2:04x})")
        fails += 1
    if fails:
        return 1
    print(f"OK: {len(VECTORS) + 1}/{len(VECTORS) + 1} DEC PDP-11 encodings match EB-23657-18.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
