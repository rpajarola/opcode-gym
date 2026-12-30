"""
tools/minicc — tiny non-optimizing C-subset compiler for opcode-gym (MIT License).
"""

from __future__ import annotations

from tools.minicc.lexer import preprocess, tokenize
from tools.minicc.parser import Parser
from tools.minicc.ir import IRBuilder
from tools.minicc.backend_alpha import compile_alpha
from tools.minicc.backend_i860 import compile_i860
from tools.minicc.backend_m68k import compile_m68k
from tools.minicc.backend_m88k import compile_m88k
from tools.minicc.backend_mips import compile_mips
from tools.minicc.backend_ns32k import compile_ns32k
from tools.minicc.backend_pdp11 import compile_pdp11
from tools.minicc.backend_ppc import compile_ppc
from tools.minicc.backend_sparc import compile_sparc
from tools.minicc.backend_sparc64 import compile_sparc64
from tools.minicc.backend_x86_16 import compile_x86_16


ARCH_PTR_SIZE = {
    "alpha": 8,
    "i860": 4,
    "m68k": 4,
    "m88k": 4,
    "mips": 4,
    "mipsel": 4,
    "mips64": 8,
    "ns32k": 4,
    "pdp11": 2,
    "ppc": 4,
    "ppc64": 8,
    "sparc": 4,
    "sparc64": 8,
    "x86_16": 2,
}


def compile_file(path: str, arch: str = "alpha", defines: dict[str, str] | None = None) -> str:
    src = preprocess(path, defines=defines)
    toks = tokenize(src)
    ptr_size = ARCH_PTR_SIZE[arch]
    prog = Parser(toks, ptr_size=ptr_size).parse_program()
    ir = IRBuilder(prog).build()
    if arch == "alpha":
        return compile_alpha(ir)
    if arch == "i860":
        return compile_i860(ir)
    if arch == "m68k":
        return compile_m68k(ir)
    if arch == "m88k":
        return compile_m88k(ir)
    if arch == "mips":
        return compile_mips(ir, big_endian=True)
    if arch == "mipsel":
        return compile_mips(ir, big_endian=False)
    if arch == "ns32k":
        return compile_ns32k(ir)
    if arch == "pdp11":
        return compile_pdp11(ir)
    if arch == "ppc":
        return compile_ppc(ir)
    if arch == "sparc":
        return compile_sparc(ir)
    if arch == "sparc64":
        return compile_sparc64(ir)
    if arch == "x86_16":
        return compile_x86_16(ir)
    raise ValueError(f"unsupported minicc target architecture: {arch}")
