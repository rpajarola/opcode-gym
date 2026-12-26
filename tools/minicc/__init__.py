"""
tools/minicc — tiny non-optimizing C-subset compiler for opcode-gym (MIT License).
"""

from __future__ import annotations

from tools.minicc.lexer import preprocess, tokenize
from tools.minicc.parser import Parser
from tools.minicc.ir import IRBuilder
from tools.minicc.backend_alpha import compile_alpha
from tools.minicc.backend_m88k import compile_m88k


ARCH_PTR_SIZE = {
    "alpha": 8,
    "m88k": 4,
    "mips": 4,
    "mips64": 8,
    "ppc": 4,
    "ppc64": 8,
}


def compile_file(path: str, arch: str = "alpha", defines: dict[str, str] | None = None) -> str:
    src = preprocess(path, defines=defines)
    toks = tokenize(src)
    ptr_size = ARCH_PTR_SIZE[arch]
    prog = Parser(toks, ptr_size=ptr_size).parse_program()
    ir = IRBuilder(prog).build()
    if arch == "alpha":
        return compile_alpha(ir)
    if arch == "m88k":
        return compile_m88k(ir)
    raise ValueError(f"unsupported minicc target architecture: {arch}")
