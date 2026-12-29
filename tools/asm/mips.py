"""
Table-driven MIPS I / II / III assembler for opcode-gym (MIT License).

Supports BOTH big-endian (SGI Indigo R3000, gxemul testmips, qemu-mips) and
little-endian (DECstation 3100/5000, qemu-mipsel) from identical source.
Uses explicit delay slots (no automatic instruction reordering).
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

GPRS = {f"${i}": i for i in range(32)}
GPRS.update({f"r{i}": i for i in range(32)})
GPRS.update({
    "$zero": 0, "$at": 1,
    "$v0": 2, "$v1": 3,
    "$a0": 4, "$a1": 5, "$a2": 6, "$a3": 7,
    "$t0": 8, "$t1": 9, "$t2": 10, "$t3": 11,
    "$t4": 12, "$t5": 13, "$t6": 14, "$t7": 15,
    "$s0": 16, "$s1": 17, "$s2": 18, "$s3": 19,
    "$s4": 20, "$s5": 21, "$s6": 22, "$s7": 23,
    "$t8": 24, "$t9": 25,
    "$k0": 26, "$k1": 27,
    "$gp": 28, "$sp": 29, "$fp": 30, "$s8": 30, "$ra": 31,
})

FPRS = {f"$f{i}": i for i in range(32)}
FPRS.update({f"f{i}": i for i in range(32)})


def parse_gpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in GPRS:
        raise ValueError(f"invalid MIPS GPR: {tok!r}")
    return GPRS[t]


def parse_fpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in FPRS:
        raise ValueError(f"invalid MIPS FPR: {tok!r}")
    return FPRS[t]


# ---------------------------------------------------------------------------
# Opcode tables (MIPS R2000/R3000/R4000 Architecture Manuals)

def enc_r(op: int, rs: int, rt: int, rd: int, sa: int, fn: int) -> int:
    return (op << 26) | (rs << 21) | (rt << 16) | (rd << 11) | ((sa & 31) << 6) | (fn & 63)


def enc_i(op: int, rs: int, rt: int, imm: int) -> int:
    return (op << 26) | (rs << 21) | (rt << 16) | _u(imm, 16)


# SPECIAL (op=0): R-type rd, rs, rt
R3_OPS = {
    "add": 0x20, "addu": 0x21, "sub": 0x22, "subu": 0x23,
    "and": 0x24, "or": 0x25, "xor": 0x26, "nor": 0x27,
    "slt": 0x2a, "sltu": 0x2b,
    "dadd": 0x2c, "daddu": 0x2d, "dsub": 0x2e, "dsubu": 0x2f,
    "movz": 0x0a, "movn": 0x0b,
}

# SPECIAL (op=0): variable shift rd, rt, rs  (rs=shift count, rt=value!)
SHIFT_VAR_OPS = {
    "sllv": 0x04, "srlv": 0x06, "srav": 0x07,
    "dsllv": 0x14, "dsrlv": 0x16, "dsrav": 0x17,
}

# SPECIAL (op=0): shift-imm rd, rt, sa
SHIFT_IMM_OPS = {
    "sll": 0x00, "srl": 0x02, "sra": 0x03,
    "dsll": 0x38, "dsrl": 0x3a, "dsra": 0x3b,
    "dsll32": 0x3c, "dsrl32": 0x3e, "dsra32": 0x3f,
}

# SPECIAL (op=0): mul/div rs, rt
MULDIV_OPS = {
    "mult": 0x18, "multu": 0x19, "div": 0x1a, "divu": 0x1b,
    "dmult": 0x1c, "dmultu": 0x1d, "ddiv": 0x1e, "ddivu": 0x1f,
}

# I-type ALU: op rt, rs, imm
I_ALU_OPS = {
    "addi": 0x08, "addiu": 0x09, "slti": 0x0a, "sltiu": 0x0b,
    "andi": 0x0c, "ori": 0x0d, "xori": 0x0e,
    "daddi": 0x18, "daddiu": 0x19,
}

# SPECIAL (op=0): conditional traps rs, rt (MIPS II)
TRAP_R_OPS = {
    "tge": 0x30, "tgeu": 0x31, "tlt": 0x32, "tltu": 0x33, "teq": 0x34, "tne": 0x36,
}

# Memory I-type: op rt, off(rs)
MEM_OPS = {
    "ldl": 0x1a, "ldr": 0x1b,
    "lb": 0x20, "lh": 0x21, "lwl": 0x22, "lw": 0x23,
    "lbu": 0x24, "lhu": 0x25, "lwr": 0x26, "lwu": 0x27,
    "sb": 0x28, "sh": 0x29, "swl": 0x2a, "sw": 0x2b,
    "sdl": 0x2c, "sdr": 0x2d, "swr": 0x2e,
    "ll": 0x30, "lld": 0x34, "ld": 0x37,
    "sc": 0x38, "scd": 0x3c, "sd": 0x3f,
}

FP_MEM_OPS = {
    "lwc1": 0x31, "ldc1": 0x35, "swc1": 0x39, "sdc1": 0x3d,
}

# Branches: rs, rt, target (or rs, target)
BR_2R_OPS = {"beq": 0x04, "bne": 0x05, "beql": 0x14, "bnel": 0x15}
BR_1R_OPS = {"blez": 0x06, "bgtz": 0x07, "blezl": 0x16, "bgtzl": 0x17}
REGIMM_OPS = {
    "bltz": 0x00, "bgez": 0x01, "bltzl": 0x02, "bgezl": 0x03,
    "bltzal": 0x10, "bgezal": 0x11, "bltzall": 0x12, "bgezall": 0x13,
}
REGIMM_TRAP_OPS = {
    "tgei": 0x08, "tgeiu": 0x09, "tlti": 0x0a, "tltiu": 0x0b, "teqi": 0x0c, "tnei": 0x0e,
}

# CP1 Floating point (op=0x11, fmt: s=16, d=17, w=20, l=21)
FP_FMT = {"s": 16, "d": 17, "w": 20, "l": 21}
FP_3 = {"add": 0x00, "sub": 0x01, "mul": 0x02, "div": 0x03}
FP_2 = {
    "sqrt": 0x04, "abs": 0x05, "mov": 0x06, "neg": 0x07,
    "round.l": 0x08, "trunc.l": 0x09, "ceil.l": 0x0a, "floor.l": 0x0b,
    "round.w": 0x0c, "trunc.w": 0x0d, "ceil.w": 0x0e, "floor.w": 0x0f,
    "recip": 0x15, "rsqrt": 0x16,
    "cvt.s": 0x20, "cvt.d": 0x21, "cvt.w": 0x24, "cvt.l": 0x25,
}
FP_4_COP1X = {
    "madd.s": 0x20, "madd.d": 0x21, "msub.s": 0x28, "msub.d": 0x29,
}
FP_CMP = {
    "c.f": 0x30, "c.un": 0x31, "c.eq": 0x32, "c.ueq": 0x33,
    "c.olt": 0x34, "c.ult": 0x35, "c.ole": 0x36, "c.ule": 0x37,
    "c.sf": 0x38, "c.ngle": 0x39, "c.seq": 0x3a, "c.ngl": 0x3b,
    "c.lt": 0x3c, "c.nge": 0x3d, "c.le": 0x3e, "c.ngt": 0x3f,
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

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"cannot parse MIPS expr {expr!r} at {expr[pos:]!r}")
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
# Assembler

@dataclass
class MipsImage:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    globals: set[str]
    relocs32: list[int]
    listing: list[str]
    big_endian: bool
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


def _parse_mem_op(opstr: str) -> tuple[str, int]:
    m = re.match(r"^(.*)\(([^()]+)\)$", opstr.strip())
    if not m:
        raise ValueError(f"invalid MIPS memory operand: {opstr!r}")
    return (m.group(1).strip() or "0"), parse_gpr(m.group(2))


class MipsAssembler:
    def __init__(self, big_endian: bool = True) -> None:
        self.big_endian = big_endian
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
                if low in (".set", ".ent", ".end", ".frame", ".mask", ".fmask", ".abicalls"):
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
            return 12  # lui + ori + addu with $s7 ($23) PIC base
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
            return [0x00000000]
        if mnem == "move":
            return [enc_r(0, parse_gpr(args[1]), 0, parse_gpr(args[0]), 0, 0x21)]  # addu rd, rs, $0
        if mnem == "ld32":
            rt = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_i(0x0f, 0, rt, (val >> 16) & 0xffff),   # lui rt, hi16
                enc_i(0x0d, rt, rt, val & 0xffff),          # ori rt, rt, lo16
            ]
        if mnem == "ldaddr":
            rt = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_i(0x0f, 0, rt, (val >> 16) & 0xffff),
                enc_i(0x0d, rt, rt, val & 0xffff),
                enc_r(0, rt, 23, rt, 0, 0x21),              # addu rt, rt, $s7 ($23)
            ]
        if mnem == "b":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x04, 0, 0, disp)]                # beq $0, $0, target
        if mnem == "bal":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x01, 0, 0x11, disp)]             # bgezal $0, target

        # SPECIAL R-type
        if mnem in R3_OPS:
            return [enc_r(0, parse_gpr(args[1]), parse_gpr(args[2]), parse_gpr(args[0]), 0, R3_OPS[mnem])]
        if mnem in SHIFT_VAR_OPS:
            return [enc_r(0, parse_gpr(args[2]), parse_gpr(args[1]), parse_gpr(args[0]), 0, SHIFT_VAR_OPS[mnem])]
        if mnem in SHIFT_IMM_OPS:
            sa, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_r(0, 0, parse_gpr(args[1]), parse_gpr(args[0]), sa, SHIFT_IMM_OPS[mnem])]
        if mnem in MULDIV_OPS:
            return [enc_r(0, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0, MULDIV_OPS[mnem])]
        if mnem in TRAP_R_OPS:
            return [enc_r(0, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0, TRAP_R_OPS[mnem])]
        if mnem == "mfhi":
            return [enc_r(0, 0, 0, parse_gpr(args[0]), 0, 0x10)]
        if mnem == "mthi":
            return [enc_r(0, parse_gpr(args[0]), 0, 0, 0, 0x11)]
        if mnem == "mflo":
            return [enc_r(0, 0, 0, parse_gpr(args[0]), 0, 0x12)]
        if mnem == "mtlo":
            return [enc_r(0, parse_gpr(args[0]), 0, 0, 0, 0x13)]
        if mnem == "jr":
            return [enc_r(0, parse_gpr(args[0]), 0, 0, 0, 0x08)]
        if mnem == "jalr":
            if len(args) == 1:
                rd, rs = 31, parse_gpr(args[0])
            else:
                rd, rs = parse_gpr(args[0]), parse_gpr(args[1])
            return [enc_r(0, rs, 0, rd, 0, 0x09)]
        if mnem == "syscall":
            code = 0
            if args:
                code, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [((code & 0xfffff) << 6) | 0x0c]
        if mnem == "break":
            code = 0
            if args:
                code, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [((code & 0xfffff) << 6) | 0x0d]
        if mnem == "sync":
            return [0x0000000f]

        # I-type ALU & lui
        if mnem == "lui":
            imm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_i(0x0f, 0, parse_gpr(args[0]), imm)]
        if mnem in I_ALU_OPS:
            imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_i(I_ALU_OPS[mnem], parse_gpr(args[1]), parse_gpr(args[0]), imm)]

        # Memory
        if mnem in MEM_OPS:
            rt = parse_gpr(args[0])
            off_s, rs = _parse_mem_op(args[1])
            off, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            return [enc_i(MEM_OPS[mnem], rs, rt, off)]
        if mnem in ("cache", "pref"):
            code, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            off_s, rs = _parse_mem_op(args[1])
            off, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            return [enc_i(0x2f if mnem == "cache" else 0x33, rs, code & 31, off)]
        if mnem in FP_MEM_OPS:
            ft = parse_fpr(args[0])
            off_s, rs = _parse_mem_op(args[1])
            off, _ = _eval_expr(off_s, symbols, local_labels, cur_pos)
            return [enc_i(FP_MEM_OPS[mnem], rs, ft, off)]

        # Branches
        if mnem in BR_2R_OPS:
            target, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(BR_2R_OPS[mnem], parse_gpr(args[0]), parse_gpr(args[1]), disp)]
        if mnem in BR_1R_OPS:
            target, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(BR_1R_OPS[mnem], parse_gpr(args[0]), 0, disp)]
        if mnem in REGIMM_OPS:
            target, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x01, parse_gpr(args[0]), REGIMM_OPS[mnem], disp)]
        if mnem in REGIMM_TRAP_OPS:
            imm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_i(0x01, parse_gpr(args[0]), REGIMM_TRAP_OPS[mnem], imm)]

        # CP0
        if mnem == "mfc0":
            return [enc_r(0x10, 0x00, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0)]
        if mnem == "mtc0":
            return [enc_r(0x10, 0x04, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0)]
        if mnem == "rfe":
            return [0x42000010]
        if mnem == "eret":
            return [0x42000018]

        # CP1 moves & branches
        if mnem == "mfc1":
            return [enc_r(0x11, 0x00, parse_gpr(args[0]), parse_fpr(args[1]), 0, 0)]
        if mnem == "dmfc1":
            return [enc_r(0x11, 0x01, parse_gpr(args[0]), parse_fpr(args[1]), 0, 0)]
        if mnem == "mtc1":
            return [enc_r(0x11, 0x04, parse_gpr(args[0]), parse_fpr(args[1]), 0, 0)]
        if mnem == "dmtc1":
            return [enc_r(0x11, 0x05, parse_gpr(args[0]), parse_fpr(args[1]), 0, 0)]
        if mnem == "cfc1":
            return [enc_r(0x11, 0x02, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0)]
        if mnem == "ctc1":
            return [enc_r(0x11, 0x06, parse_gpr(args[0]), parse_gpr(args[1]), 0, 0)]
        if mnem == "bc1f":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x11, 0x08, 0x00, disp)]
        if mnem == "bc1t":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x11, 0x08, 0x01, disp)]
        if mnem == "bc1fl":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x11, 0x08, 0x02, disp)]
        if mnem == "bc1tl":
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = (target - (cur_pos + 4)) >> 2
            return [enc_i(0x11, 0x08, 0x03, disp)]

        # CP1X 4-operand fused/unfused multiply-add (MIPS IV: madd.s/d, msub.s/d)
        if mnem in FP_4_COP1X:
            fd = parse_fpr(args[0])
            fr = parse_fpr(args[1])
            fs = parse_fpr(args[2])
            ft = parse_fpr(args[3])
            return [enc_r(0x13, fr, ft, fs, fd, FP_4_COP1X[mnem])]

        # CP1 arithmetic / convert / compare (e.g., add.d, cvt.d.w, c.lt.d)
        if "." in mnem:
            base, fmt_s = mnem.rsplit(".", 1)
            if fmt_s in FP_FMT:
                fmt = FP_FMT[fmt_s]
                if base in FP_3:
                    return [enc_r(0x11, fmt, parse_fpr(args[2]), parse_fpr(args[1]), parse_fpr(args[0]), FP_3[base])]
                if base in FP_2:
                    return [enc_r(0x11, fmt, 0, parse_fpr(args[1]), parse_fpr(args[0]), FP_2[base])]
                if base in FP_CMP:
                    return [enc_r(0x11, fmt, parse_fpr(args[1]), parse_fpr(args[0]), 0, FP_CMP[base])]

        raise ValueError(f"unknown MIPS instruction: {stmt!r}")

    def assemble(self) -> MipsImage:
        end = ">" if self.big_endian else "<"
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
                        out.extend(struct.pack(end + "H", v & 0xffff))
                elif op in (".long", ".4byte"):
                    for a in _split_args(rest):
                        lpos = len(out)
                        v, rsym = _eval_expr(a, symbols, local_labels, lpos)
                        if rsym is not None:
                            relocs32.append(lpos)
                        out.extend(struct.pack(end + "I", v & 0xffffffff))
                elif op in (".quad", ".8byte"):
                    for a in _split_args(rest):
                        v, _ = _eval_expr(a, symbols, local_labels, len(out))
                        out.extend(struct.pack(end + "Q", v & 0xffffffffffffffff))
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
                        out.extend(struct.pack(end + "I", w & 0xffffffff))
                        tag = stmt if wi == 0 else "  ..."
                        listing.append(f"0x{pos + wi * 4:06x}: {w:08x}   {tag}")

        if len(out) < bss_start:
            out.extend(b"\x00" * (bss_start - len(out)))

        return MipsImage(
            data=out,
            bss_size=bss_size,
            symbols=symbols,
            globals=self.globals,
            relocs32=relocs32,
            listing=listing,
            big_endian=self.big_endian,
            sections=sections,
        )
