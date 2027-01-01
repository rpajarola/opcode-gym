"""
Table-driven Motorola 88000 (MC88100 & MC88110) assembler for opcode-gym (MIT License).

Big-endian 32-bit fixed-width RISC ISA. Supports MC88100 and MC88110 user,
privileged, FPU (SFU1), and 88110 extended/graphics instructions, plus
standard directives (.text, .rodata, .data, .bss, .align, .org, .byte, .word,
.long, .quad, .asciz, .space, .equ, .globl, numeric local labels).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field


def _u(val: int, bits: int) -> int:
    return val & ((1 << bits) - 1)


def _sext(val: int, bits: int) -> int:
    val &= (1 << bits) - 1
    return val - (1 << bits) if val & (1 << (bits - 1)) else val


# ---------------------------------------------------------------------------
# Registers

GPRS = {f"r{i}": i for i in range(32)}
GPRS.update({f"%r{i}": i for i in range(32)})
GPRS.update({"sp": 31, "fp": 30})

XREGS = {f"x{i}": i for i in range(32)}
XREGS.update({f"%x{i}": i for i in range(32)})

CREGS = {f"cr{i}": i for i in range(64)}
CREGS.update({
    "pid": 0, "psr": 1, "epsr": 2, "ssbr": 3,
    "sxip": 4, "exip": 4, "snip": 5, "enip": 5, "sfip": 6, "vbr": 7,
    "dmt0": 8, "dmd0": 9, "dma0": 10,
    "dmt1": 11, "dmd1": 12, "dma1": 13,
    "dmt2": 14, "dmd2": 15, "dma2": 16, "srx": 16,
    "sr0": 17, "sr1": 18, "sr2": 19, "sr3": 20,
    "dlar": 50,  # MC88110 data access fault logical address
})

FCREGS = {f"fcr{i}": i for i in range(64)}
FCREGS.update({
    "fpecr": 0, "fphs1": 1, "fpls1": 2, "fphs2": 3, "fpls2": 4,
    "fppt": 5, "fprh": 6, "fprl": 7, "fpit": 8,
    "fpsr": 62, "fpcr": 63,
})

# Condition codes for bcnd / tcnd (MC88100 UM Table 3-6)
COND_CODES = {
    "gt0": 0x1, "eq0": 0x2, "ge0": 0x3,
    "lt0": 0xc, "ne0": 0xd, "le0": 0xe,
}

# Named bit positions for cmp results (for bb0/bb1 readability)
CMP_BITS = {
    "eq": 2, "ne": 3, "gt": 4, "le": 5, "lt": 6, "ge": 7,
    "hi": 8, "ls": 9, "lo": 10, "hs": 11,
}


def parse_gpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in GPRS:
        raise ValueError(f"invalid m88k GPR: {tok!r}")
    return GPRS[t]


def parse_creg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in CREGS:
        raise ValueError(f"invalid m88k control reg: {tok!r}")
    return CREGS[t]


def parse_fcreg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in FCREGS:
        raise ValueError(f"invalid m88k FPU control reg: {tok!r}")
    return FCREGS[t]


# ---------------------------------------------------------------------------
# Instruction encoding tables (Motorola MC88100 & MC88110 User's Manuals)

IMM_ALU_OPS = {
    "and": 0x10, "and.u": 0x11,
    "mask": 0x12, "mask.u": 0x13,
    "xor": 0x14, "xor.u": 0x15,
    "or": 0x16, "or.u": 0x17,
    "addu": 0x18, "subu": 0x19, "divu": 0x1a, "mulu": 0x1b, "mul": 0x1b,
    "add": 0x1c, "sub": 0x1d, "div": 0x1e, "cmp": 0x1f,
}

# Triadic register ops: op26 = 0x3d, bits 15:8 = subop
REG_ALU_OPS = {
    "and": 0x40, "and.c": 0x44,
    "xor": 0x50, "xor.c": 0x54,
    "or": 0x58, "or.c": 0x5c,
    "addu": 0x60, "addu.co": 0x61, "addu.ci": 0x62, "addu.cio": 0x63,
    "subu": 0x64, "subu.co": 0x65, "subu.ci": 0x66, "subu.cio": 0x67,
    "divu": 0x68, "divu.d": 0x69,  # divu.d is 88110
    "mul": 0x6c, "mulu": 0x6c, "mulu.d": 0x6d, "muls": 0x6e,  # mulu.d/muls are 88110
    "add": 0x70, "add.co": 0x71, "add.ci": 0x72, "add.cio": 0x73,
    "sub": 0x74, "sub.co": 0x75, "sub.ci": 0x76, "sub.cio": 0x77,
    "div": 0x78, "cmp": 0x7c,
    "clr": 0x80, "set": 0x88, "ext": 0x90, "extu": 0x98, "mak": 0xa0, "rot": 0xa8,
}

# Bitfield immediate ops: op26 = 0x3c, bits 15:10 = subop6
BF_IMM_OPS = {
    "clr": 0x20, "set": 0x22, "ext": 0x24, "extu": 0x26, "mak": 0x28, "rot": 0x2a,
}

# Immediate-offset load/store: op26
MEM_IMM_OPS = {
    "ld.hu": 0x02, "ld.bu": 0x03, "ld.d": 0x04, "ld": 0x05, "ld.h": 0x06, "ld.b": 0x07,
    "st.d": 0x08, "st": 0x09, "st.h": 0x0a, "st.b": 0x0b,
}

# Register-indexed load/store/lda/xmem: op26 = 0x3d, base bits 15:8 (bit 9 = scaled)
MEM_REG_OPS = {
    "xmem.bu": 0x00, "xmem": 0x04,
    "ld.hu": 0x08, "ld.bu": 0x0c,
    "ld.d": 0x10, "ld": 0x14, "ld.h": 0x18, "ld.b": 0x1c,
    "st.d": 0x20, "st": 0x24, "st.h": 0x28, "st.b": 0x2c,
    "lda.d": 0x30, "lda": 0x34, "lda.h": 0x38, "lda.b": 0x3c,
}

# SFU1 Floating-point (op26 = 0x21):
#   bits 15:11 = fop (5 bits)
#   bits 10:9  = t1 (0=s, 1=d, 2=x [88110])
#   bits 8:7   = t2 (0=s, 1=d, 2=x [88110])
#   bits 6:5   = td (0=s, 1=d, 2=x [88110])
FPU_OPS_3 = {"fmul": 0x00, "fadd": 0x05, "fsub": 0x06, "fdiv": 0x0e}
FPU_OPS_CMP = {"fcmp": 0x07}
FPU_OPS_2 = {"fcvt": 0x01, "flt": 0x04, "int": 0x09, "nint": 0x0a, "trnc": 0x0b, "fsqrt": 0x0f}
FPU_FMT = {"s": 0, "d": 1, "x": 2}


# ---------------------------------------------------------------------------
# Expression evaluator

_TOKEN_RE = re.compile(
    r"\s*(?:(0x[0-9a-fA-F]+|[0-9]+[fb]|[0-9]+)|([A-Za-z_.][A-Za-z0-9_.$]*)|(<<|>>|[+\-*/&|^~(),]))"
)


def _eval_expr(
    expr: str,
    symbols: dict[str, int],
    local_labels: dict[int, list[int]],
    cur_pos: int,
) -> tuple[int, str | None]:
    expr = expr.strip()
    if expr.startswith("hi16(") and expr.endswith(")"):
        v, _ = _eval_expr(expr[5:-1], symbols, local_labels, cur_pos)
        return (v >> 16) & 0xffff, None
    if expr.startswith("lo16(") and expr.endswith(")"):
        v, _ = _eval_expr(expr[5:-1], symbols, local_labels, cur_pos)
        return v & 0xffff, None

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"cannot parse m88k expr {expr!r} at {expr[pos:]!r}")
        pos = m.end()
        if m.group(1) is not None:
            tokens.append(("NUM", m.group(1)))
        elif m.group(2) is not None:
            tokens.append(("ID", m.group(2)))
        else:
            tokens.append(("OP", m.group(3)))

    idx = 0
    sym_refs: list[tuple[str, int]] = []

    def peek():
        return tokens[idx] if idx < len(tokens) else ("EOF", "")

    def take():
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def resolve_local(tok: str) -> int:
        num = int(tok[:-1])
        locs = local_labels.get(num, [])
        if tok[-1] == "b":
            cands = [p for p in locs if p <= cur_pos]
            if not cands:
                raise KeyError(f"no backward local label {tok}")
            return cands[-1]
        cands = [p for p in locs if p > cur_pos]
        if not cands:
            raise KeyError(f"no forward local label {tok}")
        return cands[0]

    def parse_or(sign=1):
        v = parse_xor(sign)
        while peek() == ("OP", "|"):
            take()
            v |= parse_xor(sign)
        return v

    def parse_xor(sign=1):
        v = parse_and(sign)
        while peek() == ("OP", "^"):
            take()
            v ^= parse_and(sign)
        return v

    def parse_and(sign=1):
        v = parse_shift(sign)
        while peek() == ("OP", "&"):
            take()
            v &= parse_shift(sign)
        return v

    def parse_shift(sign=1):
        v = parse_add(sign)
        while peek()[1] in ("<<", ">>"):
            op = take()[1]
            r = parse_add(sign)
            v = (v << r) if op == "<<" else (v >> r)
        return v

    def parse_add(sign=1):
        v = parse_mul(sign)
        while peek()[1] in ("+", "-"):
            op = take()[1]
            r = parse_mul(sign if op == "+" else -sign)
            v = (v + r) if op == "+" else (v - r)
        return v

    def parse_mul(sign=1):
        v = parse_unary(sign)
        while peek()[1] in ("*", "/"):
            op = take()[1]
            r = parse_unary(sign)
            v = (v * r) if op == "*" else (v // r)
        return v

    def parse_unary(sign=1):
        t = peek()
        if t == ("OP", "-"):
            take()
            return -parse_unary(-sign)
        if t == ("OP", "+"):
            take()
            return parse_unary(sign)
        if t == ("OP", "~"):
            take()
            return ~parse_unary(sign)
        if t == ("OP", "("):
            take()
            v = parse_or(sign)
            if take() != ("OP", ")"):
                raise ValueError(f"missing ')' in {expr!r}")
            return v
        if t[0] == "NUM":
            take()
            s = t[1]
            if not s.lower().startswith("0x") and (s.endswith("f") or s.endswith("b")):
                sym_refs.append((s, sign))
                return resolve_local(s)
            return int(s, 0)
        if t[0] == "ID":
            take()
            name = t[1]
            if name == ".":
                sym_refs.append((".", sign))
                return cur_pos
            if name in COND_CODES:
                return COND_CODES[name]
            if name in CMP_BITS:
                return CMP_BITS[name]
            if name not in symbols:
                raise KeyError(f"undefined symbol: {name}")
            sym_refs.append((name, sign))
            return symbols[name]
        raise ValueError(f"unexpected token {t} in {expr!r}")

    val = parse_or(1)
    if idx != len(tokens):
        raise ValueError(f"trailing tokens in {expr!r}")
    net = sum(s for _, s in sym_refs)
    return val, (sym_refs[0][0] if net == 1 else None)


# ---------------------------------------------------------------------------
# Assembler

@dataclass
class M88kImage:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    globals: set[str]
    relocs32: list[int]  # image offsets containing absolute 32-bit addresses
    listing: list[str]
    sections: dict[str, tuple[int, int]] = field(default_factory=dict)


def _strip_comments(src: str) -> list[tuple[int, str]]:
    out = []
    in_block = False
    for lineno, raw in enumerate(src.splitlines(), 1):
        i = 0
        buf = []
        in_str = False
        while i < len(raw):
            if in_block:
                end = raw.find("*/", i)
                if end == -1:
                    i = len(raw)
                else:
                    in_block = False
                    i = end + 2
                continue
            ch = raw[i]
            if in_str:
                buf.append(ch)
                if ch == "\\" and i + 1 < len(raw):
                    buf.append(raw[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                buf.append(ch)
                i += 1
                continue
            if raw[i:i+2] == "/*":
                in_block = True
                i += 2
                continue
            if raw[i:i+2] == "//":
                break
            buf.append(ch)
            i += 1
        out.append((lineno, "".join(buf)))
    return out


def _split_args(argstr: str) -> list[str]:
    args, cur, in_str, depth = [], [], False, 0
    i = 0
    while i < len(argstr):
        ch = argstr[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(argstr):
                cur.append(argstr[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "([<":
            depth += 1
            cur.append(ch)
        elif ch in ")]>":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    s = "".join(cur).strip()
    if s:
        args.append(s)
    return args


def _unescape_c_str(s: str) -> bytes:
    s = s.strip()
    if not (len(s) >= 2 and s[0] == '"' and s[-1] == '"'):
        raise ValueError(f"expected quoted string: {s!r}")
    inner = s[1:-1]
    out = bytearray()
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            esc = inner[i + 1]
            mp = {"n": 10, "r": 13, "t": 9, "\\": 92, '"': 34, "0": 0}
            if esc in mp:
                out.append(mp[esc])
                i += 2
                continue
        out.append(ord(inner[i]))
        i += 1
    return bytes(out)


class M88kAssembler:
    def __init__(self) -> None:
        self.equs: dict[str, int] = {}
        self.globals: set[str] = set()
        self.sec_items: dict[str, list[tuple[int, str]]] = {
            ".text": [], ".rodata": [], ".data": [], ".bss": [],
        }

    def add_source(self, src: str) -> None:
        cur_sec = ".text"
        for lineno, raw in _strip_comments(src):
            # Split statements on ';' outside string literals
            stmts, cur, in_str, i = [], [], False, 0
            while i < len(raw):
                ch = raw[i]
                if in_str:
                    cur.append(ch)
                    if ch == "\\" and i + 1 < len(raw):
                        cur.append(raw[i + 1])
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                        cur.append(ch)
                    elif ch == ";":
                        s = "".join(cur).strip()
                        if s:
                            stmts.append(s)
                        cur = []
                        i += 1
                        continue
                    else:
                        cur.append(ch)
                i += 1
            s = "".join(cur).strip()
            if s:
                stmts.append(s)

            for stmt in stmts:
                while stmt:
                    m = re.match(r"^([A-Za-z_.][A-Za-z0-9_.$]*|[0-9]+):(.*)$", stmt)
                    if not m:
                        break
                    self.sec_items[cur_sec].append((lineno, f"{m.group(1)}:"))
                    stmt = m.group(2).strip()
                if not stmt:
                    continue
                low = stmt.split(None, 1)[0].lower()
                if low in (".text", ".rodata", ".data", ".bss"):
                    cur_sec = low
                    continue
                if low in (".globl", ".global"):
                    for name in _split_args(stmt.split(None, 1)[1]):
                        self.globals.add(name)
                    continue
                if low == ".equ":
                    args = _split_args(stmt.split(None, 1)[1])
                    val, _ = _eval_expr(args[1], self.equs, {}, 0)
                    self.equs[args[0]] = val
                    continue
                self.sec_items[cur_sec].append((lineno, stmt))

    def _item_size(self, stmt: str, cur_off: int) -> int:
        if stmt.endswith(":"):
            return 0
        parts = stmt.split(None, 1)
        op = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""
        if op == ".align":
            a = 1 << int(rest.strip(), 0)
            return (a - (cur_off % a)) % a
        if op == ".balign":
            a = int(rest.strip(), 0)
            return (a - (cur_off % a)) % a
        if op == ".org":
            target, _ = _eval_expr(rest, self.equs, {}, cur_off)
            if target < cur_off:
                raise ValueError(f".org {hex(target)} backwards from {hex(cur_off)}")
            return target - cur_off
        if op == ".byte":
            return len(_split_args(rest))
        if op in (".word", ".short", ".2byte"):
            return 2 * len(_split_args(rest))
        if op in (".long", ".4byte"):
            return 4 * len(_split_args(rest))
        if op in (".quad", ".8byte"):
            return 8 * len(_split_args(rest))
        if op == ".asciz":
            return len(_unescape_c_str(rest)) + 1
        if op == ".ascii":
            return len(_unescape_c_str(rest))
        if op in (".space", ".zero"):
            sz, _ = _eval_expr(_split_args(rest)[0], self.equs, {}, cur_off)
            return sz
        if op == "ld32":
            return 8
        if op == "ldaddr":
            return 12  # or.u + or + addu with r25 (PIC base)
        return 4

    def _encode_insn(
        self,
        stmt: str,
        symbols: dict[str, int],
        local_labels: dict[int, list[int]],
        cur_pos: int,
    ) -> list[int]:
        parts = stmt.split(None, 1)
        mnem = parts[0].lower()
        args = _split_args(parts[1]) if len(parts) > 1 else []

        # Pseudo-ops
        if mnem == "nop":
            return [0xf4005800]  # or r0, r0, r0
        if mnem == "mov":
            d, s = parse_gpr(args[0]), parse_gpr(args[1])
            return [(0x3d << 26) | (d << 21) | (0 << 16) | (0x58 << 8) | s]
        if mnem == "ld32":
            d = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            hi = (val >> 16) & 0xffff
            lo = val & 0xffff
            return [
                (0x17 << 26) | (d << 21) | (0 << 16) | hi,   # or.u rD, r0, hi
                (0x16 << 26) | (d << 21) | (d << 16) | lo,   # or   rD, rD, lo
            ]
        if mnem == "ldaddr":
            # PIC address relative to r25 (_image_start)
            d = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            hi = (val >> 16) & 0xffff
            lo = val & 0xffff
            return [
                (0x17 << 26) | (d << 21) | (0 << 16) | hi,
                (0x16 << 26) | (d << 21) | (d << 16) | lo,
                (0x3d << 26) | (d << 21) | (d << 16) | (0x60 << 8) | 25,  # addu rD, rD, r25
            ]

        # rte
        if mnem == "rte":
            return [0xf400fc00]

        # Control registers: ldcr rD, crN; stcr rS, crN; xcr rD, rS, crN; fldcr/fstcr/fxcr
        if mnem in ("ldcr", "fldcr"):
            d = parse_gpr(args[0])
            cr = parse_creg(args[1]) if mnem == "ldcr" else parse_fcreg(args[1])
            sub = 0x4000 if mnem == "ldcr" else 0x4800
            return [(0x20 << 26) | (d << 21) | (cr << 5) | sub]
        if mnem in ("stcr", "fstcr"):
            s = parse_gpr(args[0])
            cr = parse_creg(args[1]) if mnem == "stcr" else parse_fcreg(args[1])
            sub = 0x8000 if mnem == "stcr" else 0x8800
            return [(0x20 << 26) | (s << 16) | (cr << 5) | sub | s]
        if mnem in ("xcr", "fxcr"):
            d = parse_gpr(args[0])
            s = parse_gpr(args[1])
            cr = parse_creg(args[2]) if mnem == "xcr" else parse_fcreg(args[2])
            sub = 0xc000 if mnem == "xcr" else 0xc800
            return [(0x20 << 26) | (d << 21) | (s << 16) | (cr << 5) | sub | s]

        # Unconditional branches: br/br.n/bsr/bsr.n target
        if mnem in ("br", "br.n", "bsr", "bsr.n"):
            op26 = {"br": 0x30, "br.n": 0x31, "bsr": 0x32, "bsr.n": 0x33}[mnem]
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - cur_pos) >> 2
            return [(op26 << 26) | _u(disp, 26)]

        # Conditional branches: bb0/bb0.n/bb1/bb1.n b5, rS1, target; bcnd/bcnd.n m5, rS1, target
        if mnem in ("bb0", "bb0.n", "bb1", "bb1.n", "bcnd", "bcnd.n"):
            op26 = {
                "bb0": 0x34, "bb0.n": 0x35, "bb1": 0x36, "bb1.n": 0x37,
                "bcnd": 0x3a, "bcnd.n": 0x3b,
            }[mnem]
            m5, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            s1 = parse_gpr(args[1])
            target, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            disp = (target - cur_pos) >> 2
            if not (-32768 <= disp <= 32767):
                raise ValueError(f"branch disp out of range: {disp} at {stmt!r}")
            return [(op26 << 26) | (_u(m5, 5) << 21) | (s1 << 16) | _u(disp, 16)]

        # Jumps: jmp/jmp.n/jsr/jsr.n rS2
        if mnem in ("jmp", "jmp.n", "jsr", "jsr.n"):
            sub = {"jmp": 0xc0, "jmp.n": 0xc4, "jsr": 0xc8, "jsr.n": 0xcc}[mnem]
            s2 = parse_gpr(args[0])
            return [(0x3d << 26) | (sub << 8) | s2]

        # ff1 / ff0: ff1 rD, rS2
        if mnem in ("ff1", "ff0"):
            sub = 0xe8 if mnem == "ff1" else 0xec
            d, s2 = parse_gpr(args[0]), parse_gpr(args[1])
            return [(0x3d << 26) | (d << 21) | (sub << 8) | s2]

        # Traps: tb0/tb1 b5, rS1, vec9; tcnd m5, rS1, vec9; tbnd rS1, rS2/imm16
        if mnem in ("tb0", "tb1", "tcnd"):
            sub6 = {"tb0": 0x34, "tb1": 0x36, "tcnd": 0x3a}[mnem]
            m5, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            s1 = parse_gpr(args[1])
            vec, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [(0x3c << 26) | (_u(m5, 5) << 21) | (s1 << 16) | (sub6 << 10) | _u(vec, 9)]
        if mnem == "tbnd":
            s1 = parse_gpr(args[0])
            if args[1].strip().lower() in GPRS:
                s2 = parse_gpr(args[1])
                return [(0x3d << 26) | (s1 << 16) | (0xf8 << 8) | s2]
            imm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [(0x3e << 26) | (s1 << 16) | _u(imm, 16)]

        # Loads / stores / lda / xmem
        if mnem in MEM_IMM_OPS or mnem in MEM_REG_OPS:
            d = parse_gpr(args[0])
            # Scaled indexed: rD, rS1[rS2]
            if len(args) == 2 and "[" in args[1]:
                m = re.match(r"^([^[\]]+)\[([^[\]]+)\]$", args[1].strip())
                if not m:
                    raise ValueError(f"bad scaled operand: {args[1]!r}")
                s1 = parse_gpr(m.group(1))
                s2 = parse_gpr(m.group(2))
                base = MEM_REG_OPS[mnem]
                return [(0x3d << 26) | (d << 21) | (s1 << 16) | ((base | 0x02) << 8) | s2]
            s1 = parse_gpr(args[1])
            third = args[2].strip().lower()
            if third in GPRS:
                s2 = GPRS[third]
                base = MEM_REG_OPS[mnem]
                return [(0x3d << 26) | (d << 21) | (s1 << 16) | (base << 8) | s2]
            imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            if mnem not in MEM_IMM_OPS:
                raise ValueError(f"{mnem} does not support immediate offset")
            return [(MEM_IMM_OPS[mnem] << 26) | (d << 21) | (s1 << 16) | _u(imm, 16)]

        # Bitfields: immediate `w<o>` or `o` (for rot) vs register rS2
        if mnem in BF_IMM_OPS:
            d = parse_gpr(args[0])
            s1 = parse_gpr(args[1])
            third = args[2].strip()
            if third.lower() in GPRS:
                s2 = GPRS[third.lower()]
                return [(0x3d << 26) | (d << 21) | (s1 << 16) | (REG_ALU_OPS[mnem] << 8) | s2]
            m = re.match(r"^([^<>]+)<([^<>]+)>$", third)
            if m:
                w, _ = _eval_expr(m.group(1), symbols, local_labels, cur_pos)
                o, _ = _eval_expr(m.group(2), symbols, local_labels, cur_pos)
                w5o5 = ((w & 0x1f) << 5) | (o & 0x1f)
            elif len(args) == 4:
                w, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
                o, _ = _eval_expr(args[3], symbols, local_labels, cur_pos)
                w5o5 = ((w & 0x1f) << 5) | (o & 0x1f)
            else:
                # rot rD, rS1, <o> (w=0)
                o, _ = _eval_expr(third, symbols, local_labels, cur_pos)
                w5o5 = o & 0x1f
            return [(0x3c << 26) | (d << 21) | (s1 << 16) | (BF_IMM_OPS[mnem] << 10) | w5o5]

        # SFU1 Floating point: e.g. fadd.sss, fcmp.dd, flt.ds, int.sd, fcvt.sd
        if "." in mnem:
            fbase, fsuf = mnem.split(".", 1)
            if fbase in FPU_OPS_3 and len(fsuf) == 3 and all(c in FPU_FMT for c in fsuf):
                td, t1, t2 = FPU_FMT[fsuf[0]], FPU_FMT[fsuf[1]], FPU_FMT[fsuf[2]]
                d, s1, s2 = parse_gpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2])
                return [(0x21 << 26) | (d << 21) | (s1 << 16) | (FPU_OPS_3[fbase] << 11) | (t1 << 9) | (t2 << 7) | (td << 5) | s2]
            if fbase in FPU_OPS_CMP and len(fsuf) == 3 and fsuf[0] == "s" and fsuf[1] in FPU_FMT and fsuf[2] in FPU_FMT:
                t1, t2 = FPU_FMT[fsuf[1]], FPU_FMT[fsuf[2]]
                d, s1, s2 = parse_gpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2])
                return [(0x21 << 26) | (d << 21) | (s1 << 16) | (0x07 << 11) | (t1 << 9) | (t2 << 7) | s2]
            if fbase in FPU_OPS_2 and len(fsuf) == 2 and all(c in FPU_FMT for c in fsuf):
                td, t2 = FPU_FMT[fsuf[0]], FPU_FMT[fsuf[1]]
                d, s2 = parse_gpr(args[0]), parse_gpr(args[1])
                if fbase == "flt":
                    # flt.ds / flt.ss: td in bits 6:5, t1=0, t2=0
                    return [(0x21 << 26) | (d << 21) | (0x04 << 11) | (td << 5) | s2]
                if fbase in ("int", "nint", "trnc"):
                    # int.ss / int.sd: t2 in bits 8:7, td=0
                    return [(0x21 << 26) | (d << 21) | (FPU_OPS_2[fbase] << 11) | (t2 << 7) | s2]
                return [(0x21 << 26) | (d << 21) | (FPU_OPS_2[fbase] << 11) | (t2 << 7) | (td << 5) | s2]

        # ALU / Logic (register or immediate)
        if mnem in REG_ALU_OPS or mnem in IMM_ALU_OPS:
            d = parse_gpr(args[0])
            s1 = parse_gpr(args[1])
            third = args[2].strip().lower()
            if third in GPRS and mnem in REG_ALU_OPS:
                s2 = GPRS[third]
                return [(0x3d << 26) | (d << 21) | (s1 << 16) | (REG_ALU_OPS[mnem] << 8) | s2]
            if mnem in IMM_ALU_OPS:
                imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
                return [(IMM_ALU_OPS[mnem] << 26) | (d << 21) | (s1 << 16) | _u(imm, 16)]

        raise ValueError(f"unknown m88k instruction: {stmt!r}")

    def assemble(self) -> M88kImage:
        symbols: dict[str, int] = dict(self.equs)
        local_labels: dict[int, list[int]] = {}
        sections: dict[str, tuple[int, int]] = {}
        cur = 0
        symbols["_image_start"] = 0

        for sec in (".text", ".rodata", ".data", ".bss"):
            if cur % 16 != 0:
                cur += 16 - (cur % 16)
            sec_start = cur
            for lineno, stmt in self.sec_items[sec]:
                if stmt.endswith(":"):
                    lbl = stmt[:-1]
                    if lbl.isdigit():
                        local_labels.setdefault(int(lbl), []).append(cur)
                    else:
                        if lbl in symbols and lbl not in self.equs:
                            raise ValueError(f"duplicate label {lbl!r} at line {lineno}")
                        symbols[lbl] = cur
                    continue
                cur += self._item_size(stmt, cur)
            sections[sec] = (sec_start, cur - sec_start)

        bss_start, bss_size = sections[".bss"]
        symbols["_bss_start"] = bss_start
        symbols["_bss_end"] = bss_start + bss_size
        symbols["_image_end"] = bss_start + bss_size

        out = bytearray()
        relocs32: list[int] = []
        listing: list[str] = []

        for sec in (".text", ".rodata", ".data"):
            sec_start, _ = sections[sec]
            if len(out) < sec_start:
                out.extend(b"\x00" * (sec_start - len(out)))
            listing.append(f"; === {sec} @ 0x{sec_start:06x} ===")
            for lineno, stmt in self.sec_items[sec]:
                if stmt.endswith(":"):
                    listing.append(f"0x{len(out):06x}:            {stmt}")
                    continue
                pos = len(out)
                parts = stmt.split(None, 1)
                op = parts[0].lower()
                rest = parts[1] if len(parts) > 1 else ""
                if op == ".align":
                    a = 1 << int(rest.strip(), 0)
                    out.extend(b"\x00" * ((a - (pos % a)) % a))
                elif op == ".balign":
                    a = int(rest.strip(), 0)
                    out.extend(b"\x00" * ((a - (pos % a)) % a))
                elif op == ".org":
                    target, _ = _eval_expr(rest, symbols, local_labels, pos)
                    out.extend(b"\x00" * (target - pos))
                elif op == ".byte":
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
                        out.append(v & 0xff)
                elif op in (".word", ".short", ".2byte"):
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
                        out.extend(struct.pack(">H", v & 0xffff))
                elif op in (".long", ".4byte"):
                    for a in _split_args(rest):
                        lpos = len(out)
                        v, rsym = _eval_expr(a, symbols, local_labels, lpos)
                        if rsym is not None:
                            relocs32.append(lpos)
                        out.extend(struct.pack(">I", v & 0xffffffff))
                elif op in (".quad", ".8byte"):
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
                        out.extend(struct.pack(">Q", v & 0xffffffffffffffff))
                elif op == ".asciz":
                    out.extend(_unescape_c_str(rest) + b"\x00")
                elif op == ".ascii":
                    out.extend(_unescape_c_str(rest))
                elif op in (".space", ".zero"):
                    args = _split_args(rest)
                    sz, _ = _eval_expr(args[0], symbols, local_labels, pos)
                    fill = 0
                    if len(args) > 1:
                        fill, _ = _eval_expr(args[1], symbols, local_labels, pos)
                    out.extend(bytes([fill & 0xff]) * sz)
                else:
                    words = self._encode_insn(stmt, symbols, local_labels, pos)
                    for wi, w in enumerate(words):
                        out.extend(struct.pack(">I", w & 0xffffffff))
                        tag = stmt if wi == 0 else "  ..."
                        listing.append(f"0x{pos + wi * 4:06x}: {w:08x}   {tag}")

        if len(out) < bss_start:
            out.extend(b"\x00" * (bss_start - len(out)))

        return M88kImage(
            data=out,
            bss_size=bss_size,
            symbols=symbols,
            globals=self.globals,
            relocs32=relocs32,
            listing=listing,
            sections=sections,
        )
