"""
Table-driven PowerPC 32-bit + PPC601 POWER-bridge assembler for opcode-gym (MIT License).

Big-endian 32-bit fixed-width RISC ISA. Supports classic PowerPC (603/604/750/
7400/970) plus PPC601 POWER-bridge instructions (abs, nabs, doz, mul, div, MQ,
RTCU/RTCL) and standard directives.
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


GPRS = {f"r{i}": i for i in range(32)}
GPRS.update({f"%r{i}": i for i in range(32)})
GPRS.update({str(i): i for i in range(32)})
GPRS["sp"] = 1

FPRS = {f"f{i}": i for i in range(32)}
FPRS.update({f"%f{i}": i for i in range(32)})
FPRS.update({str(i): i for i in range(32)})

VREGS = {f"v{i}": i for i in range(32)}
VREGS.update({f"%v{i}": i for i in range(32)})
VREGS.update({str(i): i for i in range(32)})

SPRS = {
    "mq": 0, "xer": 1, "rtcu": 4, "rtcl": 5, "dec_u": 6, "lr": 8, "ctr": 9,
    "dsisr": 18, "dar": 19, "dec": 22, "sdr1": 25, "srr0": 26, "srr1": 27,
    "tbl": 268, "tbu": 269,
    "sprg0": 272, "sprg1": 273, "sprg2": 274, "sprg3": 275,
    "pvr": 287,
}


def parse_gpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in GPRS:
        raise ValueError(f"invalid PPC GPR: {tok!r}")
    return GPRS[t]


def parse_fpr(tok: str) -> int:
    t = tok.strip().lower()
    if t not in FPRS:
        raise ValueError(f"invalid PPC FPR: {tok!r}")
    return FPRS[t]


def parse_vreg(tok: str) -> int:
    t = tok.strip().lower()
    if t not in VREGS:
        raise ValueError(f"invalid PPC AltiVec reg: {tok!r}")
    return VREGS[t]


def parse_spr(tok: str) -> int:
    t = tok.strip().lower()
    if t in SPRS:
        return SPRS[t]
    return int(t, 0)


def _enc_spr(spr: int) -> int:
    """PPC splits 10-bit SPR into (spr[4:0] << 5) | spr[9:5]."""
    return ((spr & 0x1f) << 5) | ((spr >> 5) & 0x1f)


def enc_d(op: int, rd: int, ra: int, d: int) -> int:
    return (op << 26) | (rd << 21) | (ra << 16) | _u(d, 16)


def enc_x(op: int, a: int, b: int, c: int, xo: int, rc: int = 0) -> int:
    return (op << 26) | (a << 21) | (b << 16) | (c << 11) | (xo << 1) | rc


def enc_xo(op: int, rd: int, ra: int, rb: int, oe: int, xo: int, rc: int = 0) -> int:
    return (op << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (oe << 10) | (xo << 1) | rc


def enc_a(op: int, frt: int, fra: int, frb: int, frc: int, xo: int, rc: int = 0) -> int:
    return (op << 26) | (frt << 21) | (fra << 16) | (frb << 11) | (frc << 6) | (xo << 1) | rc


# D-form memory & immediate ALU
D_MEM_OPS = {
    "lwz": 32, "lwzu": 33, "lbz": 34, "lbzu": 35,
    "stw": 36, "stwu": 37, "stb": 38, "stbu": 39,
    "lhz": 40, "lhzu": 41, "lha": 42, "lhau": 43,
    "sth": 44, "sthu": 45, "lmw": 46, "stmw": 47,
}
D_FPMEM_OPS = {"lfs": 48, "lfsu": 49, "lfd": 50, "lfdu": 51, "stfs": 52, "stfsu": 53, "stfd": 54, "stfdu": 55}
# POWER2 DS-form quadword FP loads/stores (4-byte aligned displacement, bits 30..31 = 00):
DS_FPMEM_OPS = {"lfq": 56, "lfqu": 57, "stfq": 60, "stfqu": 61}
D_ALU_RS_RA = {"ori": 24, "oris": 25, "xori": 26, "xoris": 27, "andi.": 28, "andis.": 29}
D_ALU_RT_RA = {"mulli": 7, "subfic": 8, "dozi": 9, "addic": 12, "addic.": 13, "addi": 14, "addis": 15}

# Opcode 31 XO-form (rd, ra, rb):
XO_3 = {
    "subfc": 8, "addc": 10, "mulhwu": 11, "subf": 40, "mulhw": 75,
    "subfe": 136, "adde": 138, "mullw": 235, "add": 266,
    "divwu": 459, "divw": 491,
    # PPC601 POWER-bridge 3-operand ops:
    "mul": 107, "doz": 264, "div": 331, "divs": 363,
}
XO_2 = {
    "neg": 104, "subfze": 200, "addze": 202, "subfme": 232, "addme": 234,
    # PPC601 POWER-bridge 2-operand ops:
    "abs": 360, "nabs": 488,
}

# Opcode 31 X-form logical/shift (ra, rs, rb):
X_LOG_3 = {
    "slw": 24, "and": 28, "andc": 60, "nor": 124, "eqv": 284, "xor": 316,
    "orc": 412, "or": 444, "nand": 476, "srw": 536, "sraw": 792,
    # PPC601 POWER-bridge:
    "maskg": 29, "slq": 152, "sle": 153, "sllq": 216, "sleq": 217,
    "rrib": 537, "maskir": 541,
    "srq": 664, "sre": 665, "srlq": 728, "sreq": 729,
    "sraq": 920, "srea": 921,
}
X_LOG_2 = {"cntlzw": 26, "extsh": 922, "extsb": 954}
# Opcode 31 X-form immediate shift (ra, rs, sh):
X_SH_IMM = {
    "srawi": 824,
    # PPC601 POWER-bridge:
    "sliq": 184, "slliq": 248, "sriq": 696, "srliq": 760, "sraiq": 952,
}
# Opcode 31 X-form cache management (ra, rb):
X_CACHE_2 = {
    "dcbst": 54, "dcbf": 86, "dcbtst": 246, "dcbt": 278, "icbi": 982, "dcbz": 1014,
    # POWER1 / POWER2 cache ops (update rA when rA != 0; deleted in PowerPC):
    "clf": 118, "cli": 502, "dclst": 630,
}

# Opcode 31 X-form indexed loads/stores (rt/rs, ra, rb):
X_MEM_3 = {
    "lwarx": 20, "lwzx": 23, "lwzux": 55, "lbzx": 87, "lbzux": 119,
    "stwcx.": 150, "stwx": 151, "stwux": 183, "stbx": 215, "stbux": 247,
    "lscbx": 277, "lscbx.": 277,
    "lhzx": 279, "lhzux": 311, "lhax": 343, "lhaux": 375, "sthx": 407, "sthux": 439,
    "lswx": 533, "lwbrx": 534, "stswx": 661, "stwbrx": 662, "lhbrx": 790,
    "rac": 818, "rac.": 818, "sthbrx": 918,
}

# Opcode 31 X-form indexed FP loads/stores (frt/frs, ra, rb):
X_FPMEM_3 = {
    "lfsx": 535, "lfsux": 567, "lfdx": 599, "lfdux": 631,
    "stfsx": 663, "stfsux": 695, "stfdx": 727, "stfdux": 759,
    # POWER2 quadword indexed FP loads/stores:
    "lfqx": 791, "lfqux": 823, "stfqx": 919, "stfqux": 951,
    "stfiwx": 983,
}

# Opcode 19 CR logical ops (bt, ba, bb):
CR_LOG_3 = {
    "crnor": 33, "crandc": 129, "crxor": 193, "crnand": 225,
    "crand": 257, "creqv": 289, "crorc": 417, "cror": 449,
}

# Conditional branch mnemonics -> (BO, BI)
COND_BR = {
    "blt": (12, 0), "bge": (4, 0),
    "bgt": (12, 1), "ble": (4, 1),
    "beq": (12, 2), "bne": (4, 2),
    "bso": (12, 3), "bns": (4, 3),
    "bdnz": (16, 0), "bdz": (18, 0),
}

# FP A-form (op 63 double, op 59 single):
FP_A_2 = {"fdiv": 18, "fsub": 20, "fadd": 21}   # frt, fra, frb (frc=0)
FP_A_MUL = {"fmul": 25}                         # frt, fra, frc (frb=0)
FP_A_3 = {"fmsub": 28, "fmadd": 29, "fnmsub": 30, "fnmadd": 31}  # frt, fra, frc, frb
FP_X_2 = {
    "frsp": 12, "fctiw": 14, "fctiwz": 15, "fcir": 14, "fcirz": 15,
    "fneg": 40, "fmr": 72, "fnabs": 136, "fabs": 264,
}

# AltiVec / VMX (op 31 memory, op 4 VX/VA forms)
VMX_MEM_3 = {"lvx": 103, "stvx": 231}
VMX_VX_3 = {
    "vaddubm": 0, "vaddfp": 10, "vsubfp": 74, "vadduwm": 128,
    "vcmpequw": 134, "vmrghw": 140, "vaddubs": 512,
    "vand": 1028, "vsubuwm": 1152, "vor": 1156, "vxor": 1220,
}
VMX_VX_SPLT = {"vspltisb": 780, "vspltisw": 908}
VMX_VA_4 = {"vperm": 43, "vmaddfp": 46}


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
            raise ValueError(f"cannot parse PPC expr {expr!r} at {expr[pos:]!r}")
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
class PpcImage:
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
    inner = s.strip()[1:-1]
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
        raise ValueError(f"invalid PPC memory operand: {opstr!r}")
    return (m.group(1).strip() or "0"), parse_gpr(m.group(2))


class PpcAssembler:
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
            return 12  # lis + ori + add with r30 PIC base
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
            return [0x60000000]  # ori 0, 0, 0
        if mnem == "mr":
            d, s = parse_gpr(args[0]), parse_gpr(args[1])
            return [enc_x(31, s, d, s, 444, 0)]
        if mnem == "li":
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_d(14, parse_gpr(args[0]), 0, val)]
        if mnem == "lis":
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_d(15, parse_gpr(args[0]), 0, val)]
        if mnem == "ld32":
            rd = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_d(15, rd, 0, (val >> 16) & 0xffff),
                enc_d(24, rd, rd, val & 0xffff),
            ]
        if mnem == "ldaddr":
            rd = parse_gpr(args[0])
            val, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [
                enc_d(15, rd, 0, (val >> 16) & 0xffff),
                enc_d(24, rd, rd, val & 0xffff),
                enc_xo(31, rd, rd, 30, 0, 266, 0),  # add rd, rd, r30
            ]
        if mnem == "subi":
            val, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_d(14, parse_gpr(args[0]), parse_gpr(args[1]), -val)]
        if mnem == "sub":
            return [enc_xo(31, parse_gpr(args[0]), parse_gpr(args[2]), parse_gpr(args[1]), 0, 40, 0)]

        # Simple fixed instructions
        if mnem == "blr":
            return [0x4e800020]
        if mnem == "blrl":
            return [0x4e800021]
        if mnem == "bctr":
            return [0x4e800420]
        if mnem == "bctrl":
            return [0x4e800421]
        if mnem == "rfi":
            return [0x4c000064]
        if mnem == "sc":
            return [0x44000002]
        if mnem == "sync":
            return [0x7c0004ac]
        if mnem == "isync":
            return [0x4c00012c]
        if mnem == "eieio":
            return [0x7c0006ac]

        # SPR / MSR / CR / TB moves
        if mnem == "mflr":
            return [enc_x(31, parse_gpr(args[0]), 8, 0, 339, 0)]
        if mnem == "mtlr":
            return [enc_x(31, parse_gpr(args[0]), 8, 0, 467, 0)]
        if mnem == "mfctr":
            return [enc_x(31, parse_gpr(args[0]), 9, 0, 339, 0)]
        if mnem == "mtctr":
            return [enc_x(31, parse_gpr(args[0]), 9, 0, 467, 0)]
        if mnem == "mfxer":
            return [enc_x(31, parse_gpr(args[0]), 1, 0, 339, 0)]
        if mnem == "mtxer":
            return [enc_x(31, parse_gpr(args[0]), 1, 0, 467, 0)]
        if mnem == "mfpvr":
            spr = _enc_spr(287)
            return [(31 << 26) | (parse_gpr(args[0]) << 21) | (spr << 11) | (339 << 1)]
        if mnem == "mfspr":
            spr = _enc_spr(parse_spr(args[1]))
            return [(31 << 26) | (parse_gpr(args[0]) << 21) | (spr << 11) | (339 << 1)]
        if mnem == "mtspr":
            spr = _enc_spr(parse_spr(args[0]))
            return [(31 << 26) | (parse_gpr(args[1]) << 21) | (spr << 11) | (467 << 1)]
        if mnem == "mftb":
            spr = _enc_spr(268)
            return [(31 << 26) | (parse_gpr(args[0]) << 21) | (spr << 11) | (371 << 1)]
        if mnem == "mftbu":
            spr = _enc_spr(269)
            return [(31 << 26) | (parse_gpr(args[0]) << 21) | (spr << 11) | (371 << 1)]
        if mnem == "mfmsr":
            return [enc_x(31, parse_gpr(args[0]), 0, 0, 83, 0)]
        if mnem == "mtmsr":
            return [enc_x(31, parse_gpr(args[0]), 0, 0, 146, 0)]
        if mnem == "mfcr":
            return [enc_x(31, parse_gpr(args[0]), 0, 0, 19, 0)]
        if mnem == "mtcrf":
            crm, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [(31 << 26) | (parse_gpr(args[1]) << 21) | ((crm & 0xff) << 12) | (144 << 1)]

        # Unconditional branches: b / bl / ba / bla
        if mnem in ("b", "bl", "ba", "bla"):
            aa = 1 if "a" in mnem else 0
            lk = 1 if "l" in mnem else 0
            target, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            disp = target if aa else (target - cur_pos)
            return [(18 << 26) | _u(disp, 26) & ~3 | (aa << 1) | lk]

        # Conditional branches: beq/bne/blt/bge/ble/bgt/bso/bns/bdnz/bdz [crN,] target
        if mnem in COND_BR:
            bo, bi = COND_BR[mnem]
            if len(args) == 2:
                crn = int(args[0].lower().lstrip("cr"), 0)
                bi = crn * 4 + (bi & 3)
                target_s = args[1]
            else:
                target_s = args[0]
            target, _ = _eval_expr(target_s, symbols, local_labels, cur_pos)
            disp = target - cur_pos
            if not (-32768 <= disp <= 32767):
                raise ValueError(f"PPC conditional branch out of range: {disp} at {stmt!r}")
            return [(16 << 26) | (bo << 21) | (bi << 16) | (_u(disp, 16) & ~3)]
        if mnem in ("bc", "bcl"):
            lk = 1 if mnem == "bcl" else 0
            bo, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            bi, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            target, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            disp = target - cur_pos
            if not (-32768 <= disp <= 32767):
                raise ValueError(f"PPC bc out of range: {disp} at {stmt!r}")
            return [(16 << 26) | ((bo & 31) << 21) | ((bi & 31) << 16) | (_u(disp, 16) & ~3) | lk]
        if mnem in ("bclr", "bclrl"):
            lk = 1 if mnem == "bclrl" else 0
            bo, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            bi, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_x(19, bo & 31, bi & 31, 0, 16, lk)]
        if mnem in ("beqlr", "bnelr"):
            bo, bi = (12, 2) if mnem == "beqlr" else (4, 2)
            return [enc_x(19, bo, bi, 0, 16, 0)]
        if mnem in ("bcctr", "bcctrl"):
            lk = 1 if mnem == "bcctrl" else 0
            bo, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            bi, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [enc_x(19, bo & 31, bi & 31, 0, 528, lk)]
        if mnem in ("beqctr", "bnectr", "beqctrl", "bnectrl"):
            lk = 1 if mnem.endswith("l") else 0
            bo, bi = (12, 2) if mnem.startswith("beq") else (4, 2)
            return [enc_x(19, bo, bi, 0, 528, lk)]

        # Cache management (op 31: dcbf/dcbst/dcbt/dcbtst/dcbz/icbi rA, rB)
        if mnem in X_CACHE_2:
            return [enc_x(31, 0, parse_gpr(args[0]), parse_gpr(args[1]), X_CACHE_2[mnem], 0)]
        if mnem == "clcs":
            return [enc_x(31, parse_gpr(args[0]), parse_gpr(args[1]), 0, 531, 0)]

        # Condition Register logical & move ops
        if mnem in CR_LOG_3:
            bt, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            ba, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            bb, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_x(19, bt & 31, ba & 31, bb & 31, CR_LOG_3[mnem], 0)]
        if mnem == "mcrf":
            bfd = int(args[0].lower().lstrip("cr"), 0)
            bfs = int(args[1].lower().lstrip("cr"), 0)
            return [enc_x(19, (bfd & 7) << 2, (bfs & 7) << 2, 0, 0, 0)]
        if mnem == "mcrxr":
            bfd = int(args[0].lower().lstrip("cr"), 0)
            return [enc_x(31, (bfd & 7) << 2, 0, 0, 512, 0)]

        # Load/store string immediate: lswi / stswi rD/rS, rA, NB
        if mnem in ("lswi", "stswi"):
            xo = 597 if mnem == "lswi" else 725
            nb, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_x(31, parse_gpr(args[0]), parse_gpr(args[1]), nb & 31, xo, 0)]

        # Traps: tw to, ra, rb; twi to, ra, simm
        if mnem == "tw":
            to, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [enc_x(31, to, parse_gpr(args[1]), parse_gpr(args[2]), 4, 0)]
        if mnem == "twi":
            to, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_d(3, to, parse_gpr(args[1]), imm)]

        # Compares: cmpw [cr,] ra, rb; cmplw; cmpwi; cmplwi
        if mnem in ("cmpw", "cmplw"):
            xo = 0 if mnem == "cmpw" else 32
            if len(args) == 2:
                bf, ra, rb = 0, parse_gpr(args[0]), parse_gpr(args[1])
            else:
                bf = int(args[0].lower().lstrip("cr"), 0)
                ra, rb = parse_gpr(args[1]), parse_gpr(args[2])
            return [enc_x(31, bf << 2, ra, rb, xo, 0)]
        if mnem in ("cmpwi", "cmplwi"):
            op = 11 if mnem == "cmpwi" else 10
            if len(args) == 2:
                bf, ra = 0, parse_gpr(args[0])
                imm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            else:
                bf = int(args[0].lower().lstrip("cr"), 0)
                ra = parse_gpr(args[1])
                imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_d(op, bf << 2, ra, imm)]

        # Rotate & Shift immediate
        if mnem in ("rlwinm", "rlwinm.", "rlwimi", "rlwimi."):
            rc = 1 if mnem.endswith(".") else 0
            op = 20 if mnem.startswith("rlwimi") else 21
            ra, rs = parse_gpr(args[0]), parse_gpr(args[1])
            sh, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            mb, _ = _eval_expr(args[3], symbols, local_labels, cur_pos)
            me, _ = _eval_expr(args[4], symbols, local_labels, cur_pos)
            return [(op << 26) | (rs << 21) | (ra << 16) | ((sh & 31) << 11) | ((mb & 31) << 6) | ((me & 31) << 1) | rc]
        if mnem in ("rlwnm", "rlwnm.", "rlmi", "rlmi."):
            rc = 1 if mnem.endswith(".") else 0
            op = 22 if mnem.startswith("rlmi") else 23
            ra, rs, rb = parse_gpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2])
            mb, _ = _eval_expr(args[3], symbols, local_labels, cur_pos)
            me, _ = _eval_expr(args[4], symbols, local_labels, cur_pos)
            return [(op << 26) | (rs << 21) | (ra << 16) | (rb << 11) | ((mb & 31) << 6) | ((me & 31) << 1) | rc]
        if mnem.rstrip(".") in X_SH_IMM:
            rc = 1 if mnem.endswith(".") else 0
            ra, rs = parse_gpr(args[0]), parse_gpr(args[1])
            sh, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_x(31, rs, ra, sh & 31, X_SH_IMM[mnem.rstrip(".")], rc)]

        # D-form memory
        if mnem in D_MEM_OPS:
            rt = parse_gpr(args[0])
            disp_s, ra = _parse_mem_op(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [enc_d(D_MEM_OPS[mnem], rt, ra, disp)]
        if mnem in D_FPMEM_OPS:
            frt = parse_fpr(args[0])
            disp_s, ra = _parse_mem_op(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            return [enc_d(D_FPMEM_OPS[mnem], frt, ra, disp)]
        if mnem in DS_FPMEM_OPS:
            frt = parse_fpr(args[0])
            disp_s, ra = _parse_mem_op(args[1])
            disp, _ = _eval_expr(disp_s, symbols, local_labels, cur_pos)
            if disp & 3:
                raise ValueError(f"POWER2 {mnem} displacement must be 4-byte aligned: {disp}")
            return [enc_d(DS_FPMEM_OPS[mnem], frt, ra, disp & ~3)]

        # D-form ALU
        if mnem in D_ALU_RT_RA:
            imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_d(D_ALU_RT_RA[mnem], parse_gpr(args[0]), parse_gpr(args[1]), imm)]
        if mnem in D_ALU_RS_RA:
            imm, _ = _eval_expr(args[2], symbols, local_labels, cur_pos)
            return [enc_d(D_ALU_RS_RA[mnem], parse_gpr(args[1]), parse_gpr(args[0]), imm)]

        # X-form indexed memory (rt/rs, ra, rb) & indexed FP/VMX memory
        if mnem in X_MEM_3:
            rc = 1 if mnem.endswith(".") else 0
            return [enc_x(31, parse_gpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2]), X_MEM_3[mnem], rc)]
        if mnem in X_FPMEM_3:
            return [enc_x(31, parse_fpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2]), X_FPMEM_3[mnem], 0)]
        if mnem in VMX_MEM_3:
            return [enc_x(31, parse_vreg(args[0]), parse_gpr(args[1]), parse_gpr(args[2]), VMX_MEM_3[mnem], 0)]
        if mnem in VMX_VX_3:
            return [(4 << 26) | (parse_vreg(args[0]) << 21) | (parse_vreg(args[1]) << 16) | (parse_vreg(args[2]) << 11) | VMX_VX_3[mnem]]
        if mnem in VMX_VX_SPLT:
            simm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [(4 << 26) | (parse_vreg(args[0]) << 21) | (_u(simm, 5) << 16) | VMX_VX_SPLT[mnem]]
        if mnem in VMX_VA_4:
            if mnem == "vmaddfp":
                # vmaddfp vD, vA, vC, vB -> vA * vC + vB (vB in bits 16..20, vC in bits 21..25)
                return [(4 << 26) | (parse_vreg(args[0]) << 21) | (parse_vreg(args[1]) << 16) | (parse_vreg(args[3]) << 11) | (parse_vreg(args[2]) << 6) | VMX_VA_4[mnem]]
            return [(4 << 26) | (parse_vreg(args[0]) << 21) | (parse_vreg(args[1]) << 16) | (parse_vreg(args[2]) << 11) | (parse_vreg(args[3]) << 6) | VMX_VA_4[mnem]]

        # Check optional '.' / 'o' suffixes for XO and X-log ops
        rc = 1 if mnem.endswith(".") else 0
        base = mnem[:-1] if rc else mnem
        oe = 0
        if base.endswith("o") and (base[:-1] in XO_3 or base[:-1] in XO_2):
            oe = 1
            base = base[:-1]
        if base in XO_3:
            return [enc_xo(31, parse_gpr(args[0]), parse_gpr(args[1]), parse_gpr(args[2]), oe, XO_3[base], rc)]
        if base in XO_2:
            return [enc_xo(31, parse_gpr(args[0]), parse_gpr(args[1]), 0, oe, XO_2[base], rc)]
        if base in X_LOG_3:
            return [enc_x(31, parse_gpr(args[1]), parse_gpr(args[0]), parse_gpr(args[2]), X_LOG_3[base], rc)]
        if base in X_LOG_2:
            return [enc_x(31, parse_gpr(args[1]), parse_gpr(args[0]), 0, X_LOG_2[base], rc)]

        # FPSCR instructions (op 63)
        if base == "mffs":
            return [enc_x(63, parse_fpr(args[0]), 0, 0, 583, rc)]
        if base == "mtfsf":
            fm, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [(63 << 26) | ((fm & 0xff) << 17) | (parse_fpr(args[1]) << 11) | (711 << 1) | rc]
        if base == "mtfsfi":
            bfd = int(args[0].lower().lstrip("cr"), 0)
            imm, _ = _eval_expr(args[1], symbols, local_labels, cur_pos)
            return [(63 << 26) | ((bfd & 7) << 23) | ((imm & 15) << 12) | (134 << 1) | rc]
        if base in ("mtfsb0", "mtfsb1"):
            xo = 70 if base == "mtfsb0" else 38
            crb, _ = _eval_expr(args[0], symbols, local_labels, cur_pos)
            return [enc_x(63, crb & 31, 0, 0, xo, rc)]
        if base == "mcrfs":
            bfd = int(args[0].lower().lstrip("cr"), 0)
            bfs = int(args[1].lower().lstrip("cr"), 0)
            return [enc_x(63, (bfd & 7) << 2, (bfs & 7) << 2, 0, 64, 0)]

        # Floating point (op 63 double, op 59 single)
        if base in ("fcmpu", "fcmpo"):
            xo = 0 if base == "fcmpu" else 32
            if len(args) == 2:
                bf, fa, fb = 0, parse_fpr(args[0]), parse_fpr(args[1])
            else:
                bf = int(args[0].lower().lstrip("cr"), 0)
                fa, fb = parse_fpr(args[1]), parse_fpr(args[2])
            return [enc_x(63, bf << 2, fa, fb, xo, 0)]
        if base in FP_X_2:
            return [enc_x(63, parse_fpr(args[0]), 0, parse_fpr(args[1]), FP_X_2[base], rc)]
        if base == "fsel":
            return [enc_a(63, parse_fpr(args[0]), parse_fpr(args[1]), parse_fpr(args[3]), parse_fpr(args[2]), 23, rc)]
        if base == "fres":
            return [enc_a(59, parse_fpr(args[0]), 0, parse_fpr(args[1]), 0, 24, rc)]
        if base == "frsqrte":
            return [enc_a(63, parse_fpr(args[0]), 0, parse_fpr(args[1]), 0, 26, rc)]
        if base == "fsqrt":
            return [enc_a(63, parse_fpr(args[0]), 0, parse_fpr(args[1]), 0, 22, rc)]
        if base == "fsqrts":
            return [enc_a(59, parse_fpr(args[0]), 0, parse_fpr(args[1]), 0, 22, rc)]
        is_s = base.endswith("s") and base[:-1] in (*FP_A_2, *FP_A_MUL, *FP_A_3)
        fp_op = 59 if is_s else 63
        fp_base = base[:-1] if is_s else base
        if fp_base in FP_A_2:
            return [enc_a(fp_op, parse_fpr(args[0]), parse_fpr(args[1]), parse_fpr(args[2]), 0, FP_A_2[fp_base], rc)]
        if fp_base in FP_A_MUL:
            return [enc_a(fp_op, parse_fpr(args[0]), parse_fpr(args[1]), 0, parse_fpr(args[2]), FP_A_MUL[fp_base], rc)]
        if fp_base in FP_A_3:
            return [enc_a(fp_op, parse_fpr(args[0]), parse_fpr(args[1]), parse_fpr(args[3]), parse_fpr(args[2]), FP_A_3[fp_base], rc)]

        raise ValueError(f"unknown PPC instruction: {stmt!r}")

    def assemble(self) -> PpcImage:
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

        return PpcImage(
            data=out,
            bss_size=bss_size,
            symbols=symbols,
            globals=self.globals,
            relocs32=relocs32,
            listing=listing,
            sections=sections,
        )
