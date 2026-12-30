"""
Table-driven Intel i860 (80860XR & 80860XP) assembler for opcode-gym (MIT License).

Little-endian 32-bit fixed-width RISC ISA implementing the full Intel i860
Microprocessor Programmer's Reference Manual (May 1991, 240875-001) Appendix B
encoding tables: Core REG/CTRL/Escape ops, Scalar & Pipelined IEEE-754 FPU,
all 63 Dual-Operation (PFAM/PFSM/PFMAM/PFMSM) data paths, 3D Graphics Unit,
Dual-Instruction Mode (`d.` prefix), and i860 XP extensions.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field


def _u(val: int, bits: int) -> int:
    return val & ((1 << bits) - 1)


# ---------------------------------------------------------------------------
# Registers

GPRS = {f"r{i}": i for i in range(32)}
GPRS.update({f"%r{i}": i for i in range(32)})
GPRS.update({"sp": 2, "fp": 3})

FPRS = {f"f{i}": i for i in range(32)}
FPRS.update({f"%f{i}": i for i in range(32)})

CREGS = {
    "fir": 0, "psr": 1, "dirbase": 2, "db": 3, "fsr": 4, "epsr": 5,
    # i860 XP only:
    "bear": 6, "ccr": 7, "p0": 8, "p1": 9, "p2": 10, "p3": 11,
}
CREGS.update({f"%{k}": v for k, v in list(CREGS.items())})


def parse_gpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in GPRS:
        raise ValueError(f"invalid i860 GPR: {tok!r}")
    return GPRS[t]


def parse_fpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in FPRS:
        raise ValueError(f"invalid i860 FPR: {tok!r}")
    return FPRS[t]


def parse_creg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in CREGS:
        raise ValueError(f"invalid i860 control reg: {tok!r}")
    return CREGS[t]


def is_gpr(tok: str) -> bool:
    return tok.strip().lower() in GPRS


# ---------------------------------------------------------------------------
# Encoding helpers (Intel i860 PRM May 1991, Appendix B)

def enc_reg(op: int, src2: int, dest: int, src1: int, low11: int = 0) -> int:
    return ((op & 0x3f) << 26) | ((src2 & 31) << 21) | ((dest & 31) << 16) | ((src1 & 31) << 11) | (low11 & 0x7ff)


def enc_imm(op: int, src2: int, dest: int, imm16: int) -> int:
    return ((op & 0x3f) << 26) | ((src2 & 31) << 21) | ((dest & 31) << 16) | (imm16 & 0xffff)


def enc_split(op: int, src2: int, src1: int, off16: int) -> int:
    """Split-offset format for st.x, bla, bte, btne: off[15:11] -> dest, off[10:0] -> low11."""
    off16 &= 0xffff
    return ((op & 0x3f) << 26) | ((src2 & 31) << 21) | (((off16 >> 11) & 31) << 16) | ((src1 & 31) << 11) | (off16 & 0x7ff)


def enc_ctrl(op: int, disp26: int) -> int:
    return ((op & 0x3f) << 26) | (disp26 & 0x03ffffff)


def enc_fp(src2: int, dest: int, src1: int, p: int, d: int, s: int, r: int, fop: int) -> int:
    return (
        (0x12 << 26)
        | ((src2 & 31) << 21)
        | ((dest & 31) << 16)
        | ((src1 & 31) << 11)
        | ((p & 1) << 10)
        | ((d & 1) << 9)
        | ((s & 1) << 8)
        | ((r & 1) << 7)
        | (fop & 0x7f)
    )


# REG-format ALU & Shift opcodes (reg_op, imm_op or None)
ALU_OPS: dict[str, tuple[int | None, int | None]] = {
    "addu":    (0x20, 0x21),
    "subu":    (0x22, 0x23),
    "adds":    (0x24, 0x25),
    "subs":    (0x26, 0x27),
    "shl":     (0x28, 0x29),
    "shr":     (0x2a, 0x2b),
    "shrd":    (0x2c, None),
    "shra":    (0x2e, 0x2f),
    "and":     (0x30, 0x31),
    "andh":    (None, 0x33),
    "andnot":  (0x34, 0x35),
    "andnoth": (None, 0x37),
    "or":      (0x38, 0x39),
    "orh":     (None, 0x3b),
    "xor":     (0x3c, 0x3d),
    "xorh":    (None, 0x3f),
}

# CTRL-format opcodes
CTRL_OPS = {
    "br":    0x1a,
    "call":  0x1b,
    "bc":    0x1c,
    "bc.t":  0x1d,
    "bnc":   0x1e,
    "bnc.t": 0x1f,
}

# Core Escape sub-opcodes (op = 0x13, bits 4:0)
CORE_ESC_XP = {
    "ldio":  0x08,
    "stio":  0x09,
    "ldint": 0x0a,
    "scyc":  0x0b,
}
XP_SIZES = {"b": 0, "s": 1, "l": 2}

# FP precision suffixes -> (S, R)
FP_PREC = {"ss": (0, 0), "sd": (0, 1), "ds": (1, 0), "dd": (1, 1)}

# Dual-operation mnemonics -> (P_bit, fop_7bit)  [PRM Table B-9]
DUAL_OP_TABLE: dict[str, tuple[int, int]] = {}

_PFAM = [
    "r2p1", "r2pt", "r2ap1", "r2apt",
    "i2p1", "i2pt", "i2ap1", "i2apt",
    "rat1p2", "m12apm", "ra1p2", "m12ttpa",
    "iat1p2", "m12tpm", "ia1p2", "m12tpa",
]
_PFSM = [
    "r2s1", "r2st", "r2as1", "r2ast",
    "i2s1", "i2st", "i2as1", "i2ast",
    "rat1s2", "m12asm", "ra1s2", "m12ttsa",
    "iat1s2", "m12tsm", "ia1s2", "m12tsa",
]
_PFMAM = [
    "mr2p1", "mr2pt", "mr2mp1", "mr2mpt",
    "mi2p1", "mi2pt", "mi2mp1", "mi2mpt",
    "mrmt1p2", "mm12mpm", "mrm1p2", "mm12ttpm",
    "mimt1p2", "mm12tpm", "mim1p2", None,
]
_PFMSM = [
    "mr2s1", "mr2st", "mr2ms1", "mr2mst",
    "mi2s1", "mi2st", "mi2ms1", "mi2mst",
    "mrmt1s2", "mm12msm", "mrm1s2", "mm12ttsm",
    "mimt1s2", "mm12tsm", "mim1s2", None,
]
for _dpc in range(16):
    DUAL_OP_TABLE[_PFAM[_dpc]] = (1, 0x00 | _dpc)
    DUAL_OP_TABLE[_PFSM[_dpc]] = (1, 0x10 | _dpc)
    if _PFMAM[_dpc]:
        DUAL_OP_TABLE[_PFMAM[_dpc]] = (0, 0x00 | _dpc)
    if _PFMSM[_dpc]:
        DUAL_OP_TABLE[_PFMSM[_dpc]] = (0, 0x10 | _dpc)

# FP 3-operand (fsrc1, fsrc2, fdest) with precision suffix: (P, fop)
FP_3_PREC = {
    "fmul":   (0, 0x20), "pfmul":  (1, 0x20),
    "fmlow":  (0, 0x21),
    "pfmul3": (1, 0x24),
    "fadd":   (0, 0x30), "pfadd":  (1, 0x30),
    "fsub":   (0, 0x31), "pfsub":  (1, 0x31),
}

# FP 2-operand src1 (fsrc1, fdest) with precision suffix: (P, fop)
FP_2_SRC1_PREC = {
    "fix":    (0, 0x32), "pfix":    (1, 0x32),
    "famov":  (0, 0x33), "pfamov":  (1, 0x33),
    "fmov":   (0, 0x33), "pfmov":   (1, 0x33),
    "ftrunc": (0, 0x3a), "pftrunc": (1, 0x3a),
}

# FP 2-operand src2 (fsrc2, fdest) with precision suffix: (P, fop)
FP_2_SRC2_PREC = {
    "frcp":  (0, 0x22),
    "frsqr": (0, 0x23),
}

# Graphics 3-operand without precision suffix (always S=1, R=1): (P, fop)
GFX_3_OPS = {
    "fzchkl":  (0, 0x57), "pfzchkl": (1, 0x57),
    "fzchks":  (0, 0x5f), "pfzchks": (1, 0x5f),
    "faddp":   (0, 0x50), "pfaddp":  (1, 0x50),
    "faddz":   (0, 0x51), "pfaddz":  (1, 0x51),
}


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
    if expr.startswith("ha16(") and expr.endswith(")"):
        v, _ = _eval_expr(expr[5:-1], symbols, local_labels, cur_pos)
        return ((v + 0x8000) >> 16) & 0xffff, None

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"cannot parse i860 expr {expr!r} at {expr[pos:]!r}")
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
# Lexing helpers

@dataclass
class I860Image:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    globals: set[str]
    relocs32: list[int]
    listing: list[str]
    sections: dict[str, tuple[int, int]] = field(default_factory=dict)


def _strip_comments(src: str) -> list[tuple[int, str]]:
    out = []
    in_block = False
    for lineno, raw in enumerate(src.splitlines(), 1):
        i, buf, in_str = 0, [], False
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
            if raw[i:i+2] == "//" or ch == "#":
                break
            buf.append(ch)
            i += 1
        out.append((lineno, "".join(buf)))
    return out


def _split_stmts(line: str) -> list[str]:
    stmts, cur, in_str, i = [], [], False, 0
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


def _split_args(argstr: str) -> list[str]:
    args, cur, in_str, depth, i = [], [], False, 0, 0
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


def _parse_mem_op(opstr: str) -> tuple[str, int, bool]:
    """Parse `disp_or_reg(base)[++]` -> (disp_or_reg_str, base_gpr, autoinc)."""
    s = opstr.strip()
    autoinc = False
    if s.endswith("++"):
        autoinc = True
        s = s[:-2].strip()
    m = re.match(r"^(.*)\(([^()]+)\)$", s)
    if not m:
        raise ValueError(f"invalid i860 memory operand: {opstr!r}")
    return (m.group(1).strip() or "0"), parse_gpr(m.group(2)), autoinc


# ---------------------------------------------------------------------------
# Assembler

class I860Assembler:
    def __init__(self) -> None:
        self.equs: dict[str, int] = {}
        self.globals: set[str] = set()
        self.sec_items: dict[str, list[tuple[int, str]]] = {
            ".text": [], ".rodata": [], ".data": [], ".bss": [],
        }

    def add_source(self, src: str) -> None:
        cur_sec = ".text"
        for lineno, raw in _strip_comments(src):
            for stmt in _split_stmts(raw):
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
            return 12
        return 4

    def _encode_fp(self, mnem: str, args: list[str], d_bit: int) -> int:
        # fxfr fsrc1, rdest
        if mnem == "fxfr":
            return enc_fp(0, parse_gpr(args[1]), parse_fpr(args[0]), 0, d_bit, 0, 0, 0x40)

        # (p)form fsrc1, fdest (S=1, R=1, fop=0x5a per PRM App. B p. B-8)
        if mnem in ("form", "pform"):
            p = 1 if mnem.startswith("p") else 0
            return enc_fp(0, parse_fpr(args[1]), parse_fpr(args[0]), p, d_bit, 1, 1, 0x5a)

        # Graphics 3-op without precision suffix (always S=1, R=1)
        if mnem in GFX_3_OPS:
            p, fop = GFX_3_OPS[mnem]
            return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), p, d_bit, 1, 1, fop)

        # Precision-suffixed FP/Graphics instructions
        if "." not in mnem:
            raise ValueError(f"missing precision suffix on i860 FP op: {mnem!r}")
        base, suf = mnem.rsplit(".", 1)

        # (p)fiadd / (p)fisub: .w/.ss -> (0,0), .d/.dd -> (1,1)
        if base in ("fiadd", "pfiadd", "fisub", "pfisub"):
            p = 1 if base.startswith("p") else 0
            fop = 0x49 if "add" in base else 0x4d
            if suf in ("w", "ss"):
                s, r = 0, 0
            elif suf in ("d", "dd"):
                s, r = 1, 1
            else:
                raise ValueError(f"invalid suffix {suf!r} for {base}")
            return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), p, d_bit, s, r, fop)

        if suf not in FP_PREC:
            raise ValueError(f"invalid i860 FP precision suffix {suf!r} on {mnem!r}")
        s, r = FP_PREC[suf]

        # pfgt / pfle / pfeq (P=1; pfgt clears R, pfle sets R, pfeq clears R)
        if base in ("pfgt", "pfle", "pfeq"):
            if base == "pfgt":
                return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), 1, d_bit, s, 0, 0x34)
            if base == "pfle":
                return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), 1, d_bit, s, 1, 0x34)
            return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), 1, d_bit, s, 0, 0x35)

        # Dual-op (PFAM/PFSM/PFMAM/PFMSM): mnem.p fsrc1, fsrc2, fdest
        if base in DUAL_OP_TABLE:
            p, fop = DUAL_OP_TABLE[base]
            return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), p, d_bit, s, r, fop)

        # 3-operand FP (fsrc1, fsrc2, fdest)
        if base in FP_3_PREC:
            p, fop = FP_3_PREC[base]
            return enc_fp(parse_fpr(args[1]), parse_fpr(args[2]), parse_fpr(args[0]), p, d_bit, s, r, fop)

        # 2-operand FP src1 (fsrc1, fdest)
        if base in FP_2_SRC1_PREC:
            p, fop = FP_2_SRC1_PREC[base]
            return enc_fp(0, parse_fpr(args[1]), parse_fpr(args[0]), p, d_bit, s, r, fop)

        # 2-operand FP src2 (fsrc2, fdest)
        if base in FP_2_SRC2_PREC:
            p, fop = FP_2_SRC2_PREC[base]
            return enc_fp(parse_fpr(args[0]), parse_fpr(args[1]), 0, p, d_bit, s, r, fop)

        raise ValueError(f"unknown i860 FP instruction: {mnem!r}")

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

        # Dual-instruction mode prefix `d.<fp_op>` sets bit 9 (D=1)
        if mnem.startswith("d."):
            return [self._encode_fp(mnem[2:], args, d_bit=1)]

        # Pseudo-ops
        if mnem == "nop":
            return [0xa0000000]  # shl r0, r0, r0
        if mnem == "fnop":
            return [0xb0000000]  # shrd r0, r0, r0 (Intel PRM p. 7-11)
        if mnem == "mov":
            return [enc_reg(0x28, parse_gpr(args[0]), parse_gpr(args[1]), 0)]  # shl r0, src2, dest
        if mnem == "ld32":
            # ld32 rD, expr -> orh hi16, r0, rD; or lo16, rD, rD
            rd = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_imm(0x3b, 0, rd, (val >> 16) & 0xffff),
                enc_imm(0x39, rd, rd, val & 0xffff),
            ]
        if mnem == "ldaddr":
            # PIC address relative to r15 (_image_start)
            rd = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_imm(0x3b, 0, rd, (val >> 16) & 0xffff),
                enc_imm(0x39, rd, rd, val & 0xffff),
                enc_reg(0x20, 15, rd, rd),  # addu rd, r15, rd
            ]

        # Core Escape (op = 0x13)
        if mnem == "lock":
            return [enc_reg(0x13, 0, 0, 0, 0x01)]
        if mnem == "calli":
            return [enc_reg(0x13, 0, 0, parse_gpr(args[0]), 0x02)]
        if mnem == "intovr":
            return [enc_reg(0x13, 0, 0, 0, 0x04)]
        if mnem == "unlock":
            return [enc_reg(0x13, 0, 0, 0, 0x07)]
        if "." in mnem and mnem.split(".", 1)[0] in CORE_ESC_XP:
            base, sz = mnem.split(".", 1)
            if sz not in XP_SIZES:
                raise ValueError(f"invalid XP size {sz!r} on {mnem!r}")
            sub = CORE_ESC_XP[base] | (XP_SIZES[sz] << 9)
            if base in ("ldio", "ldint"):
                # ldio.x src2, dest
                return [enc_reg(0x13, parse_gpr(args[0]), parse_gpr(args[1]), 0, sub)]
            if base == "stio":
                # stio.x src1, src2
                return [enc_reg(0x13, parse_gpr(args[1]), 0, parse_gpr(args[0]), sub)]
            # scyc.x src2
            return [enc_reg(0x13, parse_gpr(args[0]), 0, 0, sub)]

        # bri / trap
        if mnem == "bri":
            return [enc_reg(0x10, 0, 0, parse_gpr(args[0]), 0)]
        if mnem == "trap":
            return [enc_reg(0x11, parse_gpr(args[1]), parse_gpr(args[2]), parse_gpr(args[0]), 0)]

        # ld.c csrc2, rdest / st.c rsrc1, csrc2
        if mnem == "ld.c":
            return [enc_reg(0x0c, parse_creg(args[0]), parse_gpr(args[1]), 0, 0)]
        if mnem == "st.c":
            return [enc_reg(0x0e, parse_creg(args[1]), 0, parse_gpr(args[0]), 0)]

        # ixfr rsrc1, fdest
        if mnem == "ixfr":
            return [enc_reg(0x02, 0, parse_fpr(args[1]), parse_gpr(args[0]), 0)]

        # CTRL-format branches
        if mnem in CTRL_OPS:
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_ctrl(CTRL_OPS[mnem], disp)]

        # Split-offset branches: bte, btne, bla
        if mnem in ("btne", "bte"):
            target, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            if not (-32768 <= disp <= 32767):
                raise ValueError(f"{mnem} displacement out of range: {disp}")
            src2 = parse_gpr(args[1])
            base_op = 0x14 if mnem == "btne" else 0x16
            if is_gpr(args[0]):
                return [enc_split(base_op, src2, parse_gpr(args[0]), disp)]
            imm5, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [enc_split(base_op | 1, src2, imm5 & 31, disp)]

        if mnem == "bla":
            target, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            if not (-32768 <= disp <= 32767):
                raise ValueError(f"bla displacement out of range: {disp}")
            return [enc_split(0x2d, parse_gpr(args[1]), parse_gpr(args[0]), disp)]

        # Integer Load: ld.{b,s,l} disp_or_reg(base), dest
        if mnem in ("ld.b", "ld.s", "ld.l"):
            src1_s, src2, autoinc = _parse_mem_op(args[0])
            if autoinc:
                raise ValueError(f"{mnem} does not support autoincrement")
            dest = parse_gpr(args[1])
            l_bit = 0 if mnem == "ld.b" else 1
            b0 = 1 if mnem == "ld.l" else 0
            if is_gpr(src1_s):
                op = 0x00 if l_bit == 0 else 0x04
                return [enc_reg(op, src2, dest, parse_gpr(src1_s), b0)]
            imm, _ = _eval_expr(src1_s, symbols, local_labels, cur_pos)
            op = 0x01 if l_bit == 0 else 0x05
            imm16 = (imm & 0xfffe) | b0 if l_bit else (imm & 0xffff)
            return [enc_imm(op, src2, dest, imm16)]

        # Integer Store: st.{b,s,l} src1, disp(base)
        if mnem in ("st.b", "st.s", "st.l"):
            src1 = parse_gpr(args[0])
            off_s, src2, autoinc = _parse_mem_op(args[1])
            if autoinc:
                raise ValueError(f"{mnem} does not support autoincrement")
            imm, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            l_bit = 0 if mnem == "st.b" else 1
            b0 = 1 if mnem == "st.l" else 0
            op = 0x03 if l_bit == 0 else 0x07
            imm16 = (imm & 0xfffe) | b0 if l_bit else (imm & 0xffff)
            return [enc_split(op, src2, src1, imm16)]

        # FP Load/Store/Pipelined Load & Pixel Store & Flush
        if mnem in ("fld.l", "fld.d", "fld.q", "pfld.l", "pfld.d", "pfld.q"):
            src1_s, src2, autoinc = _parse_mem_op(args[0])
            fdest = parse_fpr(args[1])
            sz_bits = {"d": 0x0, "l": 0x2, "q": 0x4}[mnem[-1]] | (1 if autoinc else 0)
            base_op = 0x18 if mnem.startswith("pfld") else 0x08
            if is_gpr(src1_s):
                return [enc_reg(base_op, src2, fdest, parse_gpr(src1_s), sz_bits)]
            imm, _ = _eval_expr(src1_s, symbols, local_labels, cur_pos)
            mask = ~3 if mnem[-1] == "l" else ~7
            return [enc_imm(base_op | 1, src2, fdest, (imm & mask & 0xffff) | sz_bits)]

        if mnem in ("fst.l", "fst.d", "fst.q"):
            fsrc = parse_fpr(args[0])
            src1_s, src2, autoinc = _parse_mem_op(args[1])
            sz_bits = {"d": 0x0, "l": 0x2, "q": 0x4}[mnem[-1]] | (1 if autoinc else 0)
            if is_gpr(src1_s):
                return [enc_reg(0x0a, src2, fsrc, parse_gpr(src1_s), sz_bits)]
            imm, _ = _eval_expr(src1_s, symbols, local_labels, cur_pos)
            mask = ~3 if mnem[-1] == "l" else ~7
            return [enc_imm(0x0b, src2, fsrc, (imm & mask & 0xffff) | sz_bits)]

        if mnem == "pst.d":
            fsrc = parse_fpr(args[0])
            off_s, src2, autoinc = _parse_mem_op(args[1])
            imm, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            return [enc_imm(0x0f, src2, fsrc, (imm & ~7 & 0xffff) | (1 if autoinc else 0))]

        if mnem == "flush":
            off_s, src2, autoinc = _parse_mem_op(args[0])
            imm, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            return [enc_imm(0x0d, src2, 0, (imm & ~7 & 0xffff) | (1 if autoinc else 0))]

        # ALU / Shift / Logical
        if mnem in ALU_OPS:
            reg_op, imm_op = ALU_OPS[mnem]
            src2 = parse_gpr(args[1])
            dest = parse_gpr(args[2])
            if is_gpr(args[0]):
                if reg_op is None:
                    raise ValueError(f"{mnem} requires immediate src1")
                return [enc_reg(reg_op, src2, dest, parse_gpr(args[0]), 0)]
            if imm_op is None:
                raise ValueError(f"{mnem} requires register src1")
            imm, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [enc_imm(imm_op, src2, dest, imm)]

        # FP / Graphics instructions (single-instruction mode, D=0)
        return [self._encode_fp(mnem, args, d_bit=0)]

    def assemble(self) -> I860Image:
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
                        out.extend(struct.pack("<H", v & 0xffff))
                elif op in (".long", ".4byte"):
                    for a in _split_args(rest):
                        lpos = len(out)
                        v, rsym = _eval_expr(a, symbols, local_labels, lpos)
                        if rsym is not None:
                            relocs32.append(lpos)
                        out.extend(struct.pack("<I", v & 0xffffffff))
                elif op in (".quad", ".8byte"):
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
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

        if len(out) < bss_start:
            out.extend(b"\x00" * (bss_start - len(out)))

        return I860Image(
            data=out,
            bss_size=bss_size,
            symbols=symbols,
            globals=self.globals,
            relocs32=relocs32,
            listing=listing,
            sections=sections,
        )
