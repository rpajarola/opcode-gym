#!/usr/bin/env python3
"""
Cross-check tools/asm/alpha.py bit-for-bit against GNU alpha-linux-gnu-as.
"""

import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.asm.alpha import AlphaAssembler

TEST_INSNS = [
    "lda $1, 0($31)",
    "lda $2, -16($30)",
    "ldah $3, 0x1000($2)",
    "ldq $4, 8($30)",
    "stq $26, 0($30)",
    "ldl $5, -4($1)",
    "stl $5, 12($1)",
    "ldq_u $6, 3($1)",
    "stq_u $6, 3($1)",
    "ldl_l $4, 0($1)",
    "stl_c $4, 0($1)",
    "ldq_l $4, 0($1)",
    "stq_c $4, 0($1)",
    "addl $1, $2, $3",
    "addl/v $1, $2, $3",
    "s4addl $1, 7, $3",
    "subl $1, $2, $3",
    "subq/v $1, $2, $3",
    "addq $1, 255, $3",
    "s8addq $2, $3, $4",
    "cmpeq $1, $2, $3",
    "cmplt $1, 10, $3",
    "cmple $1, $2, $3",
    "cmpult $1, $2, $3",
    "cmpule $1, $2, $3",
    "cmpbge $1, $2, $3",
    "and $1, $2, $3",
    "bic $1, 15, $3",
    "bis $1, $2, $3",
    "ornot $1, $2, $3",
    "xor $1, $2, $3",
    "eqv $1, $2, $3",
    "cmoveq $1, $2, $3",
    "cmovne $1, 42, $3",
    "cmovlt $1, $2, $3",
    "cmovge $1, $2, $3",
    "cmovle $1, $2, $3",
    "cmovgt $1, $2, $3",
    "cmovlbs $1, $2, $3",
    "cmovlbc $1, $2, $3",
    "sll $1, $2, $3",
    "srl $1, 4, $3",
    "sra $1, 63, $3",
    "zap $1, 0xaa, $3",
    "zapnot $1, 15, $3",
    "mskbl $1, $2, $3",
    "insbl $1, $2, $3",
    "extbl $1, $2, $3",
    "mskqh $1, $2, $3",
    "insqh $1, $2, $3",
    "extqh $1, $2, $3",
    "mull $1, $2, $3",
    "mulq $1, $2, $3",
    "mulq/v $1, $2, $3",
    "umulh $1, $2, $3",
    "amask $1, $2",
    "implver $2",
    "trapb",
    "excb",
    "mb",
    "wmb",
    "rpcc $1",
    "rc $1",
    "rs $1",
    "jmp $31, ($27), 0",
    "jsr $26, ($27), 0",
    "ret $31, ($26), 1",
    "call_pal 0x83",
    "ldt $f1, 0($1)",
    "stt $f1, 8($1)",
    "lds $f2, 0($1)",
    "sts $f2, 4($1)",
    "cpys $f1, $f2, $f3",
    "cpysn $f1, $f2, $f3",
    "cpyse $f1, $f2, $f3",
    "mt_fpcr $f10",
    "mf_fpcr $f10",
    "fcmoveq $f1, $f2, $f3",
    "fcmovlt $f1, $f2, $f3",
    "cvtlq $f1, $f2",
    "cvtql $f1, $f2",
    "adds $f1, $f2, $f3",
    "adds/c $f1, $f2, $f3",
    "adds/m $f1, $f2, $f3",
    "adds/d $f1, $f2, $f3",
    "adds/su $f1, $f2, $f3",
    "adds/sud $f1, $f2, $f3",
    "adds/sui $f1, $f2, $f3",
    "subt $f1, $f2, $f3",
    "mult/c $f1, $f2, $f3",
    "divt/m $f1, $f2, $f3",
    "cmpteq $f1, $f2, $f3",
    "cmptlt/su $f1, $f2, $f3",
    "cmptle $f1, $f2, $f3",
    "cmptun/su $f1, $f2, $f3",
    "cvtts $f1, $f2",
    "cvttq/c $f1, $f2",
    "cvttq/svi $f1, $f2",
    "cvtqs $f1, $f2",
    "cvtqt/d $f1, $f2",
    "addf $f1, $f2, $f3",
    "subg/c $f1, $f2, $f3",
    "mulg $f1, $f2, $f3",
    "divf $f1, $f2, $f3",
    "cmpgeq $f1, $f2, $f3",
    "cvtgd $f1, $f2",
    "cvtdg $f1, $f2",
    "cvtgf $f1, $f2",
    "cvtgq $f1, $f2",
    "cvtgq/c $f1, $f2",
    "cvtqf $f1, $f2",
    "cvtqg $f1, $f2",
    "cvtst $f1, $f2",
    "cvtst/s $f1, $f2",
    "cvtql/v $f1, $f2",
    "cvtql/sv $f1, $f2",
    "ldf $f1, 0($1)",
    "ldg $f2, 8($1)",
    "stf $f1, 4($1)",
    "stg $f2, 16($1)",
    "fcmovne $f1, $f2, $f3",
    "fcmovge $f1, $f2, $f3",
    "fcmovle $f1, $f2, $f3",
    "fcmovgt $f1, $f2, $f3",
    "jsr_coroutine $26, ($27), 0",
    "bsr $26, .",
    "fbeq $f1, .",
    "fbne $f1, .",
    "fblt $f1, .",
    "fble $f1, .",
    "fbge $f1, .",
    "fbgt $f1, .",
    "fetch ($1)",
    "fetch_m ($1)",
    "divt/sui $f1, $f2, $f3",
    "cmpgle $f1, $f2, $f3",
    "ldbu $1, 1($2)",
    "ldwu $1, 2($2)",
    "stb $1, 1($2)",
    "stw $1, 2($2)",
    "sextb $1, $2",
    "sextw $1, $2",
    "ctpop $1, $2",
    "ctlz $1, $2",
    "cttz $1, $2",
    "itofs $1, $f2",
    "itoft $1, $f2",
    "ftois $f1, $2",
    "ftoit $f1, $2",
    "sqrts $f1, $f2",
    "sqrtt $f1, $f2",
    "sqrtt/su $f1, $f2",
    "minub8 $1, $2, $3",
    "maxub8 $1, $2, $3",
    "minsb8 $1, $2, $3",
    "maxsb8 $1, $2, $3",
    "minuw4 $1, $2, $3",
    "maxuw4 $1, $2, $3",
    "minsw4 $1, $2, $3",
    "maxsw4 $1, $2, $3",
    "perr $1, $2, $3",
    "pklb $1, $2",
    "pkwb $1, $2",
    "unpkbl $1, $2",
    "unpkbw $1, $2",
]


def main() -> int:
    src = ".text\n" + "\n".join(f"\t{ins}" for ins in TEST_INSNS) + "\n"
    asm = AlphaAssembler()
    asm.add_source(src)
    img = asm.assemble()
    ours = [struct.unpack_from("<I", img.data, i * 4)[0] for i in range(len(TEST_INSNS))]

    gas = shutil.which("alpha-linux-gnu-as")
    if not gas:
        print(f"alpha-linux-gnu-as not found; assembled {len(ours)} instructions without GAS cross-check")
        return 0

    with tempfile.TemporaryDirectory() as td:
        sfile = os.path.join(td, "t.S")
        ofile = os.path.join(td, "t.o")
        bfile = os.path.join(td, "t.bin")
        with open(sfile, "w") as f:
            f.write("\t.set noreorder\n\t.set noat\n\t.arch ev67\n" + src)
        subprocess.run([gas, "-mev67", "-o", ofile, sfile], check=True)
        objcopy = shutil.which("alpha-linux-gnu-objcopy")
        if objcopy:
            subprocess.run([objcopy, "-O", "binary", "-j", ".text", ofile, bfile], check=True)
            gas_bytes = open(bfile, "rb").read()
        else:
            raise RuntimeError("alpha-linux-gnu-objcopy missing")
        theirs = [struct.unpack_from("<I", gas_bytes, i * 4)[0] for i in range(len(TEST_INSNS))]

    mismatches = 0
    for ins, a, b in zip(TEST_INSNS, ours, theirs):
        if a != b:
            print(f"MISMATCH {ins!r}: ours=0x{a:08x} gas=0x{b:08x}")
            mismatches += 1
    if mismatches:
        return 1
    print(f"Alpha assembler cross-check PASSED ({len(TEST_INSNS)}/{len(TEST_INSNS)} exact bit matches vs GNU as)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
