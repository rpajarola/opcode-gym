#!/usr/bin/env python3
"""
Bit-for-bit cross-check of tools/asm/x86_16.py against GNU `as` (.code16,
.intel_syntax noprefix) across 8086, 80186, 80286, and 8087/80287 instructions
(MIT License).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from tools.asm.x86_16 import X86_16Assembler

INSNS = [
    # Data movement & addressing modes
    "mov ax, 0x1234",
    "mov bl, 0x7f",
    "mov cx, dx",
    "mov [bx], ax",
    "mov [bx+si], cl",
    "mov [bp+di+0x10], dx",
    "mov [bp-4], ax",
    "mov [si+0x1234], bx",
    "mov ax, [0x0500]",
    "mov byte ptr [bx+2], 0xaa",
    "mov word ptr [di-8], 0xbeef",
    "mov es:[bx+si], ax",
    "mov ds, ax",
    "mov ax, ss",
    "xchg ax, cx",
    "xchg bl, bh",
    "xchg [bx+4], dx",
    "lea si, [bp-0x20]",
    "lds si, [bx+2]",
    "les di, [bp+4]",
    "push ax",
    "push sp",
    "push es",
    "push word ptr [bx+4]",
    "pop bx",
    "pop ds",
    "pop word ptr [bp-2]",
    "pushf",
    "popf",
    "lahf",
    "sahf",
    "in al, 0x60",
    "in ax, dx",
    "out 0x20, al",
    "out dx, ax",
    "xlatb",
    # ALU, Carry, Mul, Div, BCD
    "add ax, bx",
    "add al, 0x10",
    "add cx, 5",
    "add dx, 0x1234",
    "add word ptr [bp-6], 0x1234",
    "adc ax, [si+2]",
    "sub bx, cx",
    "sbb dx, 1",
    "and ax, 0x0ff0",
    "or bl, 0x80",
    "xor di, di",
    "cmp ax, 0x55aa",
    "cmp byte ptr [bx], 0",
    "test ax, 0x8000",
    "test byte ptr [si], 0x04",
    "inc ax",
    "dec sp",
    "inc byte ptr [bx]",
    "dec word ptr [bp-4]",
    "neg ax",
    "not bl",
    "mul cx",
    "imul bx",
    "div cx",
    "idiv byte ptr [bp-1]",
    "cbw",
    "cwd",
    "aaa",
    "aas",
    "aam",
    "aam 16",
    "aad",
    "aad 16",
    "daa",
    "das",
    # Shifts & Rotates
    "shl ax, 1",
    "shr bx, cl",
    "sar dx, 1",
    "rol al, cl",
    "ror word ptr [bp-2], 1",
    "rcl cx, cl",
    "rcr dh, 1",
    # 80186+
    "pusha",
    "popa",
    "push 0x1234",
    "push 5",
    "imul ax, bx, 10",
    "imul cx, [bp-4], 0x1234",
    "shl ax, 4",
    "sar byte ptr [bx], 3",
    "enter 0x20, 0",
    "leave",
    "bound ax, [bx]",
    "insb",
    "insw",
    "outsb",
    "outsw",
    # Strings & prefixes
    "rep movsb",
    "rep movsw",
    "repe cmpsb",
    "repne scasb",
    "rep stosw",
    "lodsb",
    "lock inc word ptr [bx]",
    # Control flow
    "nop",
    "clc",
    "stc",
    "cmc",
    "cld",
    "std",
    "cli",
    "sti",
    "hlt",
    "int 0x21",
    "int3",
    "into",
    "iret",
    "ret",
    "ret 8",
    "retf",
    "retf 4",
    "call ax",
    "jmp word ptr [bx]",
    "jmp 0x1000:0x0000",
    "call 0x0008:0x1234",
    # 80286 system & protected mode
    "lgdt [bx]",
    "sgdt [bp-8]",
    "lidt [si+4]",
    "sidt [di]",
    "lldt ax",
    "sldt bx",
    "ltr cx",
    "str dx",
    "lmsw ax",
    "smsw [bp-2]",
    "clts",
    "lar ax, bx",
    "lsl cx, [si]",
    "verr dx",
    "verw [bp-4]",
    "arpl ax, bx",
    "arpl [bx+2], cx",
    # 8087 / 80287 x87 FPU
    "fninit",
    "finit",
    "fnstcw [bp-2]",
    "fldcw [bp-2]",
    "fnstsw [bp-2]",
    "fnstsw ax",
    "fnclex",
    "fld dword ptr [bx]",
    "fld qword ptr [bx]",
    "fld tbyte ptr [bx]",
    "fild word ptr [bx]",
    "fild dword ptr [bx]",
    "fild qword ptr [bx]",
    "fst dword ptr [bx]",
    "fstp qword ptr [bx]",
    "fstp tbyte ptr [bx]",
    "fist word ptr [bx]",
    "fistp dword ptr [bx]",
    "fistp qword ptr [bx]",
    "fld st(2)",
    "fxch st(1)",
    "fldz",
    "fld1",
    "fldpi",
    "fadd st(0), st(1)",
    "faddp st(1), st(0)",
    "fsub st(0), st(2)",
    "fsubp st(1), st(0)",
    "fsubrp st(1), st(0)",
    "fmul dword ptr [bx]",
    "fmulp st(1), st(0)",
    "fdiv qword ptr [bx]",
    "fdivp st(1), st(0)",
    "fdivrp st(1), st(0)",
    "fsqrt",
    "fabs",
    "fchs",
    "frndint",
    "fscale",
    "fprem",
    "fcom st(1)",
    "fcomp qword ptr [bx]",
    "fcompp",
    "ftst",
    "fxam",
    "fsetpm",
    "fldl2t",
    "fldl2e",
    "fldlg2",
    "fldln2",
    "f2xm1",
    "fyl2x",
    "fyl2xp1",
    "fptan",
    "fpatan",
    "fxtract",
    "fdecstp",
    "fincstp",
    "ffree st(3)",
    "fbld tbyte ptr [bx]",
    "fbstp tbyte ptr [bp-10]",
    "fiadd word ptr [bx]",
    "fiadd dword ptr [bx+4]",
    "fimul word ptr [si]",
    "ficom dword ptr [di]",
    "ficomp word ptr [bx]",
    "fisub dword ptr [bx]",
    "fisubr word ptr [bx]",
    "fidiv word ptr [bx]",
    "fidivr dword ptr [bx]",
    "fnstenv [bx]",
    "fldenv [bx]",
    "fnsave [bx]",
    "fsave [bx]",
    "frstor [bx]",
    "fndisi",
    "fneni",
]


def _gnu_assemble_one(insn: str) -> bytes:
    as_bin = shutil.which("as")
    objcopy = shutil.which("objcopy")
    assert as_bin and objcopy
    with tempfile.TemporaryDirectory(prefix="og-x86as-") as td:
        s_path = os.path.join(td, "t.s")
        o_path = os.path.join(td, "t.o")
        b_path = os.path.join(td, "t.bin")
        with open(s_path, "w", encoding="utf-8") as f:
            f.write(".code16\n.intel_syntax noprefix\n.text\n\t" + insn + "\n")
        subprocess.run([as_bin, "--32", "-o", o_path, s_path], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run([objcopy, "-O", "binary", "-j", ".text", o_path, b_path], check=True)
        return open(b_path, "rb").read()


def main() -> int:
    if not shutil.which("as"):
        print("SKIP: GNU as not found")
        return 0
    fails = 0
    for insn in INSNS:
        asm = X86_16Assembler()
        asm.add_source(".text\n\t" + insn + "\n")
        got = bytes(asm.assemble().code)
        exp = _gnu_assemble_one(insn)
        if got != exp:
            print(f"MISMATCH: {insn:32s} got={got.hex()} exp={exp.hex()}", file=sys.stderr)
            fails += 1
    if fails:
        print(f"FAILED {fails}/{len(INSNS)} x86_16 instructions vs GNU as", file=sys.stderr)
        return 1
    print(f"OK: {len(INSNS)}/{len(INSNS)} 16-bit x86 instructions match GNU as bit-for-bit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
