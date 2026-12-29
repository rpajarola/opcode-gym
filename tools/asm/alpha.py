"""
Table-driven Alpha AXP assembler for opcode-gym (MIT License).

Supports EV4/EV5/EV6 user-mode instructions (integer, byte/shift, multiply,
branches, jumps, memory, IEEE-754 & VAX floating-point, barriers, BWX/AMASK/
IMPLVER) plus 21064 PALmode instructions (hw_mfpr, hw_mtpr, hw_ld, hw_st,
hw_rei) and common directives (.text, .rodata, .data, .bss, .align, .org,
.byte, .word, .long, .quad, .asciz, .space, .equ, .globl, numeric labels).

Produces a flat contiguous image starting at offset 0 along with a symbol
table, REL_ABS64 relocation offsets, and an annotated disassembly listing.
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
# Register parsing

INT_REGS = {f"${i}": i for i in range(32)}
INT_REGS.update({f"r{i}": i for i in range(32)})
INT_REGS.update({
    "v0": 0,
    "t0": 1, "t1": 2, "t2": 3, "t3": 4, "t4": 5, "t5": 6, "t6": 7, "t7": 8,
    "s0": 9, "s1": 10, "s2": 11, "s3": 12, "s4": 13, "s5": 14, "fp": 15, "s6": 15,
    "a0": 16, "a1": 17, "a2": 18, "a3": 19, "a4": 20, "a5": 21,
    "t8": 22, "t9": 23, "t10": 24, "t11": 25,
    "ra": 26, "t12": 27, "pv": 27, "at": 28, "gp": 29, "sp": 30, "zero": 31,
})

FP_REGS = {f"$f{i}": i for i in range(32)}
FP_REGS.update({f"f{i}": i for i in range(32)})


def parse_ireg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in INT_REGS:
        raise ValueError(f"invalid integer register: {tok!r}")
    return INT_REGS[t]


def parse_freg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in FP_REGS:
        raise ValueError(f"invalid FP register: {tok!r}")
    return FP_REGS[t]


# ---------------------------------------------------------------------------
# Instruction encoding tables (Alpha Architecture Reference Manual)

def enc_mem(op: int, ra: int, rb: int, disp: int) -> int:
    return (op << 26) | (ra << 21) | (rb << 16) | _u(disp, 16)


def enc_bra(op: int, ra: int, disp_words: int) -> int:
    if not (-(1 << 20) <= disp_words < (1 << 20)):
        raise ValueError(f"branch displacement out of range: {disp_words}")
    return (op << 26) | (ra << 21) | _u(disp_words, 21)


def enc_opr_reg(op: int, ra: int, rb: int, func: int, rc: int) -> int:
    return (op << 26) | (ra << 21) | (rb << 16) | (0 << 12) | (func << 5) | rc


def enc_opr_lit(op: int, ra: int, lit: int, func: int, rc: int) -> int:
    if not (0 <= lit <= 255):
        raise ValueError(f"operate literal out of range (0..255): {lit}")
    return (op << 26) | (ra << 21) | (lit << 13) | (1 << 12) | (func << 5) | rc


def enc_fp(op: int, fa: int, fb: int, func: int, fc: int) -> int:
    return (op << 26) | (fa << 21) | (fb << 16) | (func << 5) | fc


MEM_OPS = {
    "lda": 0x08, "ldah": 0x09,
    "ldbu": 0x0a, "ldq_u": 0x0b, "ldwu": 0x0c,
    "stw": 0x0d, "stb": 0x0e, "stq_u": 0x0f,
    "ldl": 0x28, "ldq": 0x29, "ldl_l": 0x2a, "ldq_l": 0x2b,
    "stl": 0x2c, "stq": 0x2d, "stl_c": 0x2e, "stq_c": 0x2f,
}

FP_MEM_OPS = {
    "ldf": 0x20, "ldg": 0x21, "lds": 0x22, "ldt": 0x23,
    "stf": 0x24, "stg": 0x25, "sts": 0x26, "stt": 0x27,
}

JMP_OPS = {
    "jmp": 0, "jsr": 1, "ret": 2, "jsr_coroutine": 3,
}

BRA_OPS = {
    "br": 0x30, "bsr": 0x34,
    "blbc": 0x38, "beq": 0x39, "blt": 0x3a, "ble": 0x3b,
    "blbs": 0x3c, "bne": 0x3d, "bge": 0x3e, "bgt": 0x3f,
}

FBRA_OPS = {
    "fbeq": 0x31, "fblt": 0x32, "fble": 0x33,
    "fbne": 0x35, "fbge": 0x36, "fbgt": 0x37,
}

# (opcode, func)
OPR_OPS = {
    # 0x10 integer arithmetic
    "addl": (0x10, 0x00), "s4addl": (0x10, 0x02),
    "subl": (0x10, 0x09), "s4subl": (0x10, 0x0b),
    "cmpbge": (0x10, 0x0f), "s8addl": (0x10, 0x12),
    "s8subl": (0x10, 0x1b), "cmpult": (0x10, 0x1d),
    "addq": (0x10, 0x20), "s4addq": (0x10, 0x22),
    "subq": (0x10, 0x29), "s4subq": (0x10, 0x2b),
    "cmpeq": (0x10, 0x2d), "s8addq": (0x10, 0x32),
    "s8subq": (0x10, 0x3b), "cmpule": (0x10, 0x3d),
    "addl/v": (0x10, 0x40), "subl/v": (0x10, 0x49),
    "cmplt": (0x10, 0x4d),
    "addq/v": (0x10, 0x60), "subq/v": (0x10, 0x69),
    "cmple": (0x10, 0x6d),
    # 0x11 logic & cmov
    "and": (0x11, 0x00), "bic": (0x11, 0x08),
    "cmovlbs": (0x11, 0x14), "cmovlbc": (0x11, 0x16),
    "bis": (0x11, 0x20), "cmoveq": (0x11, 0x24),
    "cmovne": (0x11, 0x26), "ornot": (0x11, 0x28),
    "xor": (0x11, 0x40), "cmovlt": (0x11, 0x44),
    "cmovge": (0x11, 0x46), "eqv": (0x11, 0x48),
    "amask": (0x11, 0x61), "cmovle": (0x11, 0x64),
    "cmovgt": (0x11, 0x66), "implver": (0x11, 0x6c),
    # 0x12 shift & byte manipulation
    "mskbl": (0x12, 0x02), "extbl": (0x12, 0x06), "insbl": (0x12, 0x0b),
    "mskwl": (0x12, 0x12), "extwl": (0x12, 0x16), "inswl": (0x12, 0x1b),
    "mskll": (0x12, 0x22), "extll": (0x12, 0x26), "insll": (0x12, 0x2b),
    "zap": (0x12, 0x30), "zapnot": (0x12, 0x31),
    "mskql": (0x12, 0x32), "srl": (0x12, 0x34), "extql": (0x12, 0x36),
    "sll": (0x12, 0x39), "insql": (0x12, 0x3b), "sra": (0x12, 0x3c),
    "mskwh": (0x12, 0x52), "inswh": (0x12, 0x57), "extwh": (0x12, 0x5a),
    "msklh": (0x12, 0x62), "inslh": (0x12, 0x67), "extlh": (0x12, 0x6a),
    "mskqh": (0x12, 0x72), "insqh": (0x12, 0x77), "extqh": (0x12, 0x7a),
    # 0x13 multiply
    "mull": (0x13, 0x00), "mulq": (0x13, 0x20), "umulh": (0x13, 0x30),
    "mull/v": (0x13, 0x40), "mulq/v": (0x13, 0x60),
    # 0x1c BWX / CIX / MVI
    "sextb": (0x1c, 0x00), "sextw": (0x1c, 0x01),
    "ctpop": (0x1c, 0x30), "perr": (0x1c, 0x31), "ctlz": (0x1c, 0x32), "cttz": (0x1c, 0x33),
    "unpkbw": (0x1c, 0x34), "unpkbl": (0x1c, 0x35), "pkwb": (0x1c, 0x36), "pklb": (0x1c, 0x37),
    "minsb8": (0x1c, 0x38), "minsw4": (0x1c, 0x39), "minub8": (0x1c, 0x3a), "minuw4": (0x1c, 0x3b),
    "maxub8": (0x1c, 0x3c), "maxuw4": (0x1c, 0x3d), "maxsb8": (0x1c, 0x3e), "maxsw4": (0x1c, 0x3f),
}

# 0x14 FIX FP-sqrt base function codes (bits 5:0)
FIX_SQRT_BASE = {
    "sqrts": 0x0b, "sqrtt": 0x2b,
}
FIX_ITOF = {"itofs": 0x004, "itoft": 0x024}
FIX_FTOI = {"ftois": 0x078, "ftoit": 0x070}

# 0x17 FP misc
FP_MISC_3 = {
    "cpys": 0x020, "cpysn": 0x021, "cpyse": 0x022,
    "fcmoveq": 0x02a, "fcmovne": 0x02b, "fcmovlt": 0x02c,
    "fcmovge": 0x02d, "fcmovle": 0x02e, "fcmovgt": 0x02f,
}
FP_MISC_2 = {
    "cvtlq": 0x010, "cvtql": 0x030, "cvtql/v": 0x130, "cvtql/sv": 0x530,
}
FP_MISC_1 = {
    "mt_fpcr": 0x024, "mf_fpcr": 0x025,
}

# 0x16 IEEE FP base function codes (bits 5:0)
IEEE_BASE_3 = {
    "adds": 0x00, "subs": 0x01, "muls": 0x02, "divs": 0x03,
    "addt": 0x20, "subt": 0x21, "mult": 0x22, "divt": 0x23,
    "cmptun": 0x24, "cmpteq": 0x25, "cmptlt": 0x26, "cmptle": 0x27,
}
IEEE_BASE_2 = {
    "cvtts": 0x2c, "cvttq": 0x2f, "cvtqs": 0x3c, "cvtqt": 0x3e, "cvtst": 0x2ac,
}

# 0x15 VAX FP base function codes
VAX_BASE_3 = {
    "addf": 0x00, "subf": 0x01, "mulf": 0x02, "divf": 0x03,
    "addg": 0x20, "subg": 0x21, "mulg": 0x22, "divg": 0x23,
    "cmpgeq": 0x25, "cmpglt": 0x26, "cmpgle": 0x27,
}
VAX_BASE_2 = {
    "cvtdg": 0x1e, "cvtgf": 0x2c, "cvtgd": 0x2d, "cvtgq": 0x2f,
    "cvtqf": 0x3c, "cvtqg": 0x3e,
}


def ieee_func_code(base: str, qual: str) -> int:
    """Compute 11-bit Alpha IEEE FP function field from base + qualifier."""
    if base == "cvtst":
        q = qual.lower()
        if q == "":
            return 0x2ac
        if q == "s":
            return 0x6ac
        raise ValueError(f"unsupported cvtst qualifier: {qual!r}")
    if base in IEEE_BASE_3:
        fn = IEEE_BASE_3[base]
    elif base in IEEE_BASE_2:
        fn = IEEE_BASE_2[base]
    else:
        raise ValueError(f"unknown IEEE FP op: {base}")

    q = qual.lower()
    # Rounding mode bits (bits 7:6): c=00, m=01, normal=10, d=11
    if "c" in q:
        rnd = 0x000
    elif "m" in q:
        rnd = 0x040
    elif "d" in q:
        rnd = 0x0c0
    else:
        rnd = 0x080

    # Trap mode bits (bits 10:8)
    # Normal=000, /u or /v=001, /s=100, /su or /sv=101, /sui or /svi=111
    has_s = "s" in q
    has_u = "u" in q or "v" in q
    has_i = "i" in q
    if has_s and has_u and has_i:
        trp = 0x700
    elif has_s and has_u:
        trp = 0x500
    elif has_s:
        trp = 0x400
    elif has_u:
        trp = 0x100
    else:
        trp = 0x000
    return trp | rnd | fn


def vax_func_code(base: str, qual: str) -> int:
    if base in VAX_BASE_3:
        fn = VAX_BASE_3[base]
    elif base in VAX_BASE_2:
        fn = VAX_BASE_2[base]
    else:
        raise ValueError(f"unknown VAX FP op: {base}")
    q = qual.lower()
    if "c" in q:
        rnd = 0x000
    else:
        rnd = 0x080
    has_s = "s" in q
    has_u = "u" in q or "v" in q
    if has_s and has_u:
        trp = 0x500
    elif has_s:
        trp = 0x400
    elif has_u:
        trp = 0x100
    else:
        trp = 0x000
    return trp | rnd | fn


MISC_0 = {
    "trapb": 0x0000, "excb": 0x0400, "mb": 0x4000, "wmb": 0x4400,
}
MISC_1R = {
    "rpcc": 0xc000, "rc": 0xe000, "rs": 0xf000,
}
MISC_MEM = {
    "fetch": 0x8000, "fetch_m": 0xa000, "ecb": 0xe800, "wh64": 0xf800,
}


# ---------------------------------------------------------------------------
# Expression evaluator for assembler constants / label differences

_TOKEN_RE = re.compile(
    r"\s*(?:(0x[0-9a-fA-F]+|[0-9]+[fb]|[0-9]+)|([A-Za-z_.][A-Za-z0-9_.$]*)|(<<|>>|[+\-*/&|^~(),]))"
)


def _eval_expr(
    expr: str,
    symbols: dict[str, int],
    local_labels: dict[int, list[int]],
    cur_pos: int,
) -> tuple[int, str | None]:
    """Evaluate an integer expression.
    Returns (value, reloc_sym_or_None). If the expression references a single
    base-relative symbol (like `sym` or `sym + 8`), reloc_sym is returned so
    `.quad` can record a REL_ABS64 entry.
    """
    expr = expr.strip()
    if expr.startswith("#"):
        expr = expr[1:].strip()

    # Check simple `hi(expr)` / `lo(expr)` helper functions
    if expr.startswith("hi(") and expr.endswith(")"):
        v, _ = _eval_expr(expr[3:-1], symbols, local_labels, cur_pos)
        lo = _sext(v, 16)
        return _sext((v - lo) >> 16, 16), None
    if expr.startswith("lo(") and expr.endswith(")"):
        v, _ = _eval_expr(expr[3:-1], symbols, local_labels, cur_pos)
        return _sext(v, 16), None

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"cannot parse expression {expr!r} at {expr[pos:]!r}")
        pos = m.end()
        if m.group(1) is not None:
            tokens.append(("NUM", m.group(1)))
        elif m.group(2) is not None:
            tokens.append(("ID", m.group(2)))
        else:
            tokens.append(("OP", m.group(3)))

    idx = 0
    sym_refs: list[tuple[str, int]] = []  # (name, sign)

    def peek():
        return tokens[idx] if idx < len(tokens) else ("EOF", "")

    def take():
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def resolve_local(tok: str) -> int:
        num = int(tok[:-1])
        direction = tok[-1]
        locs = local_labels.get(num, [])
        if direction == "b":
            cands = [p for p in locs if p <= cur_pos]
            if not cands:
                raise KeyError(f"no backward local label {tok}")
            return cands[-1]
        else:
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
            if name not in symbols:
                raise KeyError(f"undefined symbol: {name}")
            sym_refs.append((name, sign))
            return symbols[name]
        raise ValueError(f"unexpected token {t} in {expr!r}")

    val = parse_or(1)
    if idx != len(tokens):
        raise ValueError(f"trailing tokens in {expr!r}")

    # Net relocatable symbol count: e.g. sym1 - sym2 has net 0 (constant diff),
    # whereas `sym` or `sym + 8` has net +1 (relocatable address!).
    net = sum(s for _, s in sym_refs)
    reloc_sym = sym_refs[0][0] if net == 1 else None
    return val, reloc_sym


# ---------------------------------------------------------------------------
# Assembler

@dataclass
class AsmImage:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    globals: set[str]
    relocs64: list[int]  # image offsets containing absolute 64-bit addresses
    listing: list[str]
    sections: dict[str, tuple[int, int]] = field(default_factory=dict)


def _strip_comments(src: str) -> list[tuple[int, str]]:
    """Strip /* ... */ and # / // comments while preserving line numbers."""
    out: list[tuple[int, str]] = []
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
            if ch == "#" and (i == 0 or raw[i-1] in " \t;,"):
                # Allow #imm only after comma/whitespace? Actually Alpha uses plain integers
                # or #imm; treat `#` as comment only if not followed by digit/minus/hex.
                nxt = raw[i+1:i+2]
                if not (nxt.isdigit() or nxt == "-"):
                    break
            buf.append(ch)
            i += 1
        out.append((lineno, "".join(buf)))
    return out


def _split_args(argstr: str) -> list[str]:
    args = []
    cur = []
    in_str = False
    depth = 0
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
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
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
            if esc == "x" and i + 3 < len(inner):
                out.append(int(inner[i + 2:i + 4], 16))
                i += 4
                continue
        out.append(ord(inner[i]))
        i += 1
    return bytes(out)


def _split_statements(line: str) -> list[str]:
    """Split a line on ';' outside strings."""
    stmts = []
    cur = []
    in_str = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(line):
                cur.append(line[i + 1])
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
    return stmts


def _parse_mem_operand(opstr: str) -> tuple[str, int]:
    """Parse `disp(rb)` or `(rb)` -> (disp_expr, rb_num)."""
    m = re.match(r"^(.*)\(([^()]+)\)$", opstr.strip())
    if not m:
        raise ValueError(f"invalid memory operand: {opstr!r}")
    disp_str = m.group(1).strip() or "0"
    rb = parse_ireg(m.group(2))
    return disp_str, rb


class AlphaAssembler:
    def __init__(self) -> None:
        self.equs: dict[str, int] = {}
        self.globals: set[str] = set()
        self.sec_items: dict[str, list[tuple[int, str]]] = {
            ".text": [], ".rodata": [], ".data": [], ".bss": [],
        }

    def add_source(self, src: str) -> None:
        cur_sec = ".text"
        for lineno, raw in _strip_comments(src):
            for stmt in _split_statements(raw):
                # Strip leading labels one by one
                while True:
                    m = re.match(r"^([A-Za-z_.][A-Za-z0-9_.$]*|[0-9]+):(.*)$", stmt)
                    if not m:
                        break
                    lbl = m.group(1)
                    self.sec_items[cur_sec].append((lineno, f"{lbl}:"))
                    stmt = m.group(2).strip()
                if not stmt:
                    continue
                low = stmt.split(None, 1)[0].lower()
                if low in (".text", ".rodata", ".data", ".bss"):
                    cur_sec = low
                    continue
                if low == ".section":
                    rest = stmt.split(None, 1)[1].split(",")[0].strip().strip('"')
                    if rest.startswith(".rodata"):
                        cur_sec = ".rodata"
                    elif rest.startswith(".data"):
                        cur_sec = ".data"
                    elif rest.startswith(".bss"):
                        cur_sec = ".bss"
                    else:
                        cur_sec = ".text"
                    continue
                if low in (".set", ".ent", ".end", ".frame", ".mask", ".fmask", ".prologue", ".file", ".ident"):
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
            p = int(rest.strip(), 0)
            a = 1 << p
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
        if op == "ldaddr":
            return 8  # ldah + lda relative to gp ($29)
        if op == "ldiq":
            return 16  # worst-case 4-ins sequence? Better: always emit exact size based on value!
        return 4

    def _ldiq_words(self, reg: int, val: int) -> list[int]:
        """Emit 1 to 4 instructions to load any 64-bit integer into `reg`."""
        s = _sext(val, 64)
        if -32768 <= s <= 32767:
            return [enc_mem(0x08, reg, 31, s)]
        if -(1 << 31) <= s < (1 << 31):
            lo = _sext(s, 16)
            hi = _sext((s - lo) >> 16, 16)
            return [enc_mem(0x09, reg, 31, hi), enc_mem(0x08, reg, reg, lo)]
        # Full 64-bit constant: build upper 32 bits, shift left 32, add lower 32 bits
        # Using unsigned lower 32 bits via sll/ldah/lda carefully:
        # Actually: hi32 = (val - sext32(val)) >> 32; lo32 = sext32(val)
        lo32 = _sext(val, 32)
        hi32 = _sext((val - lo32) >> 32, 32)
        hi_lo = _sext(hi32, 16)
        hi_hi = _sext((hi32 - hi_lo) >> 16, 16)
        lo_lo = _sext(lo32, 16)
        lo_hi = _sext((lo32 - lo_lo) >> 16, 16)
        words = []
        if hi_hi != 0:
            words.append(enc_mem(0x09, reg, 31, hi_hi))
            if hi_lo != 0:
                words.append(enc_mem(0x08, reg, reg, hi_lo))
        else:
            words.append(enc_mem(0x08, reg, 31, hi_lo))
        words.append(enc_opr_lit(0x12, reg, 32, 0x39, reg))  # sll reg, 32, reg
        if lo_hi != 0:
            words.append(enc_mem(0x09, reg, reg, lo_hi))
        if lo_lo != 0:
            words.append(enc_mem(0x08, reg, reg, lo_lo))
        return words

    def _encode_insn(
        self,
        stmt: str,
        symbols: dict[str, int],
        local_labels: dict[int, list[int]],
        cur_pos: int,
    ) -> list[int]:
        parts = stmt.split(None, 1)
        mnem = parts[0].lower()
        argstr = parts[1] if len(parts) > 1 else ""
        args = _split_args(argstr)

        # Pseudo-instructions
        if mnem == "nop":
            return [enc_opr_reg(0x11, 31, 31, 0x20, 31)]  # bis $31, $31, $31
        if mnem == "fnop":
            return [enc_fp(0x17, 31, 31, 0x020, 31)]  # cpys $f31, $f31, $f31
        if mnem == "clr":
            return [enc_opr_reg(0x11, 31, 31, 0x20, parse_ireg(args[0]))]
        if mnem == "mov":
            # mov src/imm, dst
            dst = parse_ireg(args[1])
            src_tok = args[0].strip().lower()
            if src_tok in INT_REGS:
                return [enc_opr_reg(0x11, 31, INT_REGS[src_tok], 0x20, dst)]
            val, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            if 0 <= val <= 255:
                return [enc_opr_lit(0x11, 31, val, 0x20, dst)]
            return [enc_mem(0x08, dst, 31, val)]
        if mnem == "sextl":
            return [enc_opr_reg(0x10, 31, parse_ireg(args[0]), 0x00, parse_ireg(args[1]))]
        if mnem == "not":
            return [enc_opr_reg(0x11, 31, parse_ireg(args[0]), 0x28, parse_ireg(args[1]))]
        if mnem == "negq":
            return [enc_opr_reg(0x10, 31, parse_ireg(args[0]), 0x29, parse_ireg(args[1]))]
        if mnem == "negl":
            return [enc_opr_reg(0x10, 31, parse_ireg(args[0]), 0x09, parse_ireg(args[1]))]
        if mnem == "ldiq":
            dst = parse_ireg(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return self._ldiq_words(dst, val)
        if mnem == "ldaddr":
            # ldaddr reg, sym  -> ldah reg, hi(sym)($29); lda reg, lo(sym)(reg)
            dst = parse_ireg(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            lo = _sext(val, 16)
            hi = _sext((val - lo) >> 16, 16)
            return [enc_mem(0x09, dst, 29, hi), enc_mem(0x08, dst, dst, lo)]

        # call_pal
        if mnem == "call_pal":
            val, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [_u(val, 26)]

        # 21064 PALmode instructions
        if mnem == "hw_mfpr":
            ra = parse_ireg(args[0])
            ipr, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [(0x19 << 26) | (ra << 21) | (ra << 16) | _u(ipr, 16)]
        if mnem == "hw_mtpr":
            ra = parse_ireg(args[0])
            ipr, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [(0x1d << 26) | (ra << 21) | (ra << 16) | _u(ipr, 16)]
        if mnem == "hw_ldq_p":
            ra = parse_ireg(args[0])
            disp_s, rb = _parse_mem_operand(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [(0x1b << 26) | (ra << 21) | (rb << 16) | 0x9000 | _u(disp, 12)]
        if mnem == "hw_stq_p":
            ra = parse_ireg(args[0])
            disp_s, rb = _parse_mem_operand(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [(0x1f << 26) | (ra << 21) | (rb << 16) | 0x9000 | _u(disp, 12)]
        if mnem == "hw_rei":
            return [(0x1e << 26) | (31 << 21) | (31 << 16) | 0x8000]

        # Memory ops
        if mnem in MEM_OPS:
            ra = parse_ireg(args[0])
            disp_s, rb = _parse_mem_operand(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [enc_mem(MEM_OPS[mnem], ra, rb, disp)]
        if mnem in FP_MEM_OPS:
            fa = parse_freg(args[0])
            disp_s, rb = _parse_mem_operand(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [enc_mem(FP_MEM_OPS[mnem], fa, rb, disp)]

        # Misc 0x18
        if mnem in MISC_0:
            return [enc_mem(0x18, 0, 0, MISC_0[mnem])]
        if mnem in MISC_1R:
            ra = parse_ireg(args[0])
            rb = 31 if mnem == "rpcc" else 0
            return [enc_mem(0x18, ra, rb, MISC_1R[mnem])]
        if mnem in MISC_MEM:
            _, rb = _parse_mem_operand(args[0])
            return [enc_mem(0x18, 31, rb, MISC_MEM[mnem])]

        # Jumps (0x1a): jmp/jsr/ret ra, (rb), hint  (or short forms: ret ($26), jmp ($1))
        if mnem in JMP_OPS:
            sub = JMP_OPS[mnem]
            if len(args) == 1:
                ra = 31
                _, rb = _parse_mem_operand(args[0])
                hint = 1 if mnem == "ret" else 0
            elif len(args) == 2:
                ra = parse_ireg(args[0])
                _, rb = _parse_mem_operand(args[1])
                hint = 1 if mnem == "ret" else 0
            else:
                ra = parse_ireg(args[0])
                _, rb = _parse_mem_operand(args[1])
                hint, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [(0x1a << 26) | (ra << 21) | (rb << 16) | (sub << 14) | _u(hint, 14)]

        # Branches
        if mnem in BRA_OPS:
            if mnem == "br" and len(args) == 1:
                ra = 31
                target_s = args[0]
            else:
                ra = parse_ireg(args[0])
                target_s = args[1]
            target, _ = _eval_expr(target_s, symbols, local_labels, cur_pos)
            disp_words = (target - (cur_pos + 4)) >> 2
            return [enc_bra(BRA_OPS[mnem], ra, disp_words)]
        if mnem in FBRA_OPS:
            fa = parse_freg(args[0])
            target, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            disp_words = (target - (cur_pos + 4)) >> 2
            return [enc_bra(FBRA_OPS[mnem], fa, disp_words)]

        # Operate instructions
        if mnem in OPR_OPS:
            op, fn = OPR_OPS[mnem]
            # Unary forms: implver rc (ra=31, lit=1), amask rb/lit, rc (ra=31), sextb/sextw rb/lit, rc (ra=31), ctpop/ctlz/cttz rb, rc (ra=31)
            if mnem == "implver" and len(args) == 1:
                return [enc_opr_lit(op, 31, 1, fn, parse_ireg(args[0]))]
            if mnem in ("amask", "sextb", "sextw", "ctpop", "ctlz", "cttz", "pklb", "pkwb", "unpkbl", "unpkbw") and len(args) == 2:
                rb_tok = args[0].strip().lower()
                rc = parse_ireg(args[1])
                if rb_tok in INT_REGS:
                    return [enc_opr_reg(op, 31, INT_REGS[rb_tok], fn, rc)]
                lit, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
                return [enc_opr_lit(op, 31, lit, fn, rc)]
            ra = parse_ireg(args[0])
            rb_tok = args[1].strip().lower()
            rc = parse_ireg(args[2])
            if rb_tok in INT_REGS:
                return [enc_opr_reg(op, ra, INT_REGS[rb_tok], fn, rc)]
            lit, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_opr_lit(op, ra, lit, fn, rc)]

        # FP misc (0x17)
        if mnem in FP_MISC_3:
            return [enc_fp(0x17, parse_freg(args[0]), parse_freg(args[1]), FP_MISC_3[mnem], parse_freg(args[2]))]
        if mnem in FP_MISC_2:
            return [enc_fp(0x17, 31, parse_freg(args[0]), FP_MISC_2[mnem], parse_freg(args[1]))]
        if mnem in FP_MISC_1:
            fa = parse_freg(args[0])
            return [enc_fp(0x17, fa, fa, FP_MISC_1[mnem], fa)]

        # FIX int<->fp moves & sqrt (0x14 / 0x1c)
        if mnem in FIX_ITOF:
            return [enc_fp(0x14, parse_ireg(args[0]), 31, FIX_ITOF[mnem], parse_freg(args[1]))]
        if mnem in FIX_FTOI:
            return [enc_fp(0x1c, parse_freg(args[0]), 31, FIX_FTOI[mnem], parse_ireg(args[1]))]

        # IEEE FP (0x16), FIX sqrt (0x14), and VAX FP (0x15)
        base, qual = (mnem.split("/", 1) + [""])[:2]
        if base in FIX_SQRT_BASE:
            q = qual.lower()
            rnd = 0x000 if "c" in q else (0x040 if "m" in q else (0x0c0 if "d" in q else 0x080))
            has_s, has_u, has_i = "s" in q, ("u" in q or "v" in q), "i" in q
            trp = 0x700 if (has_s and has_u and has_i) else (0x500 if (has_s and has_u) else (0x400 if has_s else (0x100 if has_u else 0x000)))
            return [enc_fp(0x14, 31, parse_freg(args[0]), trp | rnd | FIX_SQRT_BASE[base], parse_freg(args[1]))]
        if base in IEEE_BASE_3:
            fn = ieee_func_code(base, qual)
            return [enc_fp(0x16, parse_freg(args[0]), parse_freg(args[1]), fn, parse_freg(args[2]))]
        if base in IEEE_BASE_2:
            fn = ieee_func_code(base, qual)
            return [enc_fp(0x16, 31, parse_freg(args[0]), fn, parse_freg(args[1]))]
        if base in VAX_BASE_3:
            fn = vax_func_code(base, qual)
            return [enc_fp(0x15, parse_freg(args[0]), parse_freg(args[1]), fn, parse_freg(args[2]))]
        if base in VAX_BASE_2:
            fn = vax_func_code(base, qual)
            return [enc_fp(0x15, 31, parse_freg(args[0]), fn, parse_freg(args[1]))]

        raise ValueError(f"unknown Alpha instruction: {stmt!r}")

    def assemble(self) -> AsmImage:
        # Pass 1: layout sections contiguously (.text, .rodata, .data, .bss)
        # Note: ldiq size depends on value, which is always a known constant in pass 1.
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
                parts = stmt.split(None, 1)
                if parts[0].lower() == "ldiq":
                    args = _split_args(parts[1])
                    val, _ = _eval_expr(args[1], self.equs, {}, cur)
                    cur += 4 * len(self._ldiq_words(0, val))
                else:
                    cur += self._item_size(stmt, cur)
            sections[sec] = (sec_start, cur - sec_start)

        data_end = sections[".data"][0] + sections[".data"][1]
        bss_start, bss_size = sections[".bss"]
        symbols["_image_end"] = bss_start + bss_size
        symbols["_bss_start"] = bss_start
        symbols["_bss_end"] = bss_start + bss_size

        # Pass 2: emit bytes + relocs + listing
        out = bytearray()
        relocs64: list[int] = []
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
                    pad = (a - (pos % a)) % a
                    out.extend(b"\x00" * pad)
                elif op == ".balign":
                    a = int(rest.strip(), 0)
                    pad = (a - (pos % a)) % a
                    out.extend(b"\x00" * pad)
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
                        out.extend(struct.pack("<H", v & 0xffff))
                elif op in (".long", ".4byte"):
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
                        out.extend(struct.pack("<I", v & 0xffffffff))
                elif op in (".quad", ".8byte"):
                    for a in _split_args(rest):
                        qpos = len(out)
                        v, rsym = _eval_expr(a, symbols, local_labels, qpos)
                        if rsym is not None:
                            relocs64.append(qpos)
                        out.extend(struct.pack("<Q", v & 0xffffffffffffffff))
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
                        out.extend(struct.pack("<I", w & 0xffffffff))
                        tag = stmt if wi == 0 else "  ..."
                        listing.append(f"0x{pos + wi * 4:06x}: {w:08x}   {tag}")

        # Pad up to bss_start so file bytes align cleanly with bss_start
        if len(out) < bss_start:
            out.extend(b"\x00" * (bss_start - len(out)))

        return AsmImage(
            data=out,
            bss_size=bss_size,
            symbols=symbols,
            globals=self.globals,
            relocs64=relocs64,
            listing=listing,
            sections=sections,
        )
