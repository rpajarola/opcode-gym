"""
Self-contained 32-bit Big-Endian SPARC (V7, V8, and V8+/V9) assembler for
opcode-gym (MIT License).

Encodings follow the SPARC Architecture Manual Version 7, Version 8, and
Version 9. Self-tested in test/test_asm_sparc.py.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import re
import struct
from typing import Any


@dataclass
class AsmImage:
    data: bytearray
    bss_size: int
    relocs32: list[int]
    relocs64: list[int]
    symbols: dict[str, int]
    listing: list[str]


def _parse_reg(tok: str) -> int | None:
    t = tok.strip().lower()
    if t.startswith("%"):
        t = t[1:]
    if t == "sp":
        return 14
    if t == "fp":
        return 30
    if len(t) >= 2 and t[0] == "r" and t[1:].isdigit():
        n = int(t[1:])
        return n if 0 <= n <= 31 else None
    if len(t) == 2 and t[1] in "01234567":
        d = int(t[1])
        if t[0] == "g":
            return d
        if t[0] == "o":
            return 8 + d
        if t[0] == "l":
            return 16 + d
        if t[0] == "i":
            return 24 + d
    return None


def _parse_freg(tok: str) -> int | None:
    t = tok.strip().lower()
    if t.startswith("%"):
        t = t[1:]
    if t.startswith("f") and t[1:].isdigit():
        n = int(t[1:])
        if 0 <= n <= 31:
            return n
        if 32 <= n <= 62 and (n & 1) == 0:
            # SPARC V9 double/quad encoding: bit 5 moves into bit 0
            return (n & 30) | ((n >> 5) & 1)
    return None


_BICC = {
    "bn": 0, "be": 1, "bz": 1, "ble": 2, "bl": 3,
    "bleu": 4, "bcs": 5, "blu": 5, "bneg": 6, "bvs": 7,
    "ba": 8, "bne": 9, "bnz": 9, "bg": 10, "bge": 11,
    "bgu": 12, "bcc": 13, "bgeu": 13, "bpos": 14, "bvc": 15,
}

_FBFCC = {
    "fbn": 0, "fbne": 1, "fbnz": 1, "fblg": 2, "fbul": 3,
    "fbl": 4, "fbug": 5, "fbg": 6, "fbu": 7,
    "fba": 8, "fbe": 9, "fbz": 9, "fbue": 10, "fbge": 11,
    "fbuge": 12, "fble": 13, "fbule": 14, "fbo": 15,
}

_TICC = {
    "tn": 0, "te": 1, "tz": 1, "tle": 2, "tl": 3,
    "tleu": 4, "tcs": 5, "tlu": 5, "tneg": 6, "tvs": 7,
    "ta": 8, "tne": 9, "tnz": 9, "tg": 10, "tge": 11,
    "tgu": 12, "tcc": 13, "tgeu": 13, "tpos": 14, "tvc": 15,
}

_RCOND = {
    "z": 1, "e": 1, "lez": 2, "lz": 3,
    "nz": 5, "ne": 5, "gz": 6, "gez": 7,
}

_MOVCC_ICC = {
    "n": 0, "e": 1, "z": 1, "le": 2, "l": 3,
    "leu": 4, "cs": 5, "lu": 5, "neg": 6, "vs": 7,
    "a": 8, "ne": 9, "nz": 9, "g": 10, "ge": 11,
    "gu": 12, "cc": 13, "geu": 13, "pos": 14, "vc": 15,
}

_MOVCC_FCC = {
    "fn": 0, "fne": 1, "fnz": 1, "flg": 2, "ful": 3,
    "fl": 4, "fug": 5, "fg": 6, "fu": 7,
    "fa": 8, "fe": 9, "fz": 9, "fue": 10, "fge": 11,
    "fuge": 12, "fle": 13, "fule": 14, "fo": 15,
}

_ALU_OP3 = {
    "add": 0x00, "and": 0x01, "or": 0x02, "xor": 0x03,
    "sub": 0x04, "andn": 0x05, "orn": 0x06, "xnor": 0x07,
    "addx": 0x08, "addc": 0x08, "mulx": 0x09, "umul": 0x0a, "smul": 0x0b,
    "subx": 0x0c, "subc": 0x0c, "udivx": 0x0d, "udiv": 0x0e, "sdiv": 0x0f,
    "addcc": 0x10, "andcc": 0x11, "orcc": 0x12, "xorcc": 0x13,
    "subcc": 0x14, "andncc": 0x15, "orncc": 0x16, "xnorcc": 0x17,
    "addxcc": 0x18, "addccc": 0x18, "umulcc": 0x1a, "smulcc": 0x1b,
    "subxcc": 0x1c, "subccc": 0x1c, "divscc": 0x1d, "udivcc": 0x1e, "sdivcc": 0x1f,
    "taddcc": 0x20, "tsubcc": 0x21, "taddcctv": 0x22, "tsubcctv": 0x23,
    "mulscc": 0x24, "scan": 0x2c, "sdivx": 0x2d,
}

_SHIFT_OP3 = {
    "sll": (0x25, 0), "srl": (0x26, 0), "sra": (0x27, 0),
    "sllx": (0x25, 1), "srlx": (0x26, 1), "srax": (0x27, 1),
}

_LD_OP3 = {
    "ld": 0x00, "lduw": 0x00, "ldub": 0x01, "lduh": 0x02, "ldd": 0x03,
    "ldsw": 0x08, "ldsb": 0x09, "ldsh": 0x0a, "ldx": 0x0b,
    "ldstub": 0x0d, "swap": 0x0f,
}

_LDA_OP3 = {
    "lda": 0x10, "lduwa": 0x10, "lduba": 0x11, "lduha": 0x12, "ldda": 0x13,
    "ldswa": 0x18, "ldsba": 0x19, "ldsha": 0x1a, "ldxa": 0x1b,
    "ldstuba": 0x1d, "swapa": 0x1f,
}

_ST_OP3 = {
    "st": 0x04, "stw": 0x04, "stb": 0x05, "sth": 0x06, "std": 0x07, "stx": 0x0e,
}

_STA_OP3 = {
    "sta": 0x14, "stwa": 0x14, "stba": 0x15, "stha": 0x16, "stda": 0x17, "stxa": 0x1e,
}

# FPop1 (op3 = 0x34): (opf, n_ops) where n_ops=2 means (rs2, rd), n_ops=3 means (rs1, rs2, rd)
_FPOP1 = {
    "fmovs": (0x001, 2), "fmovd": (0x002, 2), "fmovq": (0x003, 2),
    "fnegs": (0x005, 2), "fnegd": (0x006, 2), "fnegq": (0x007, 2),
    "fabss": (0x009, 2), "fabsd": (0x00a, 2), "fabsq": (0x00b, 2),
    "fsqrts": (0x029, 2), "fsqrtd": (0x02a, 2), "fsqrtq": (0x02b, 2),
    "fadds": (0x041, 3), "faddd": (0x042, 3), "faddq": (0x043, 3),
    "fsubs": (0x045, 3), "fsubd": (0x046, 3), "fsubq": (0x047, 3),
    "fmuls": (0x049, 3), "fmuld": (0x04a, 3), "fmulq": (0x04b, 3),
    "fdivs": (0x04d, 3), "fdivd": (0x04e, 3), "fdivq": (0x04f, 3),
    "fsmuld": (0x069, 3), "fdmulq": (0x06e, 3),
    "fstox": (0x081, 2), "fdtox": (0x082, 2), "fqtox": (0x083, 2),
    "fxtos": (0x084, 2), "fxtod": (0x088, 2), "fxtoq": (0x08c, 2),
    "fitos": (0x0c4, 2), "fdtos": (0x0c6, 2), "fqtos": (0x0c7, 2),
    "fitod": (0x0c8, 2), "fstod": (0x0c9, 2), "fqtod": (0x0cb, 2),
    "fitoq": (0x0cc, 2), "fstoq": (0x0cd, 2), "fdtoq": (0x0ce, 2),
    "fstoi": (0x0d1, 2), "fdtoi": (0x0d2, 2), "fqtoi": (0x0d3, 2),
}

_FPOP2_CMP = {
    "fcmps": 0x051, "fcmpd": 0x052, "fcmpq": 0x053,
    "fcmpes": 0x055, "fcmped": 0x056, "fcmpeq": 0x057,
}

# UltraSPARC VIS 1 & VIS 2 IMPDEP1 (op=2, op3=0x36): (opf, form)
# Forms: "f0" (rd), "f1_rs1" (rs1, rd), "f1_rs2" (rs2, rd), "f2" (rs1, rs2, rd),
#        "f2i" (f_rs1, f_rs2, int_rd), "i2" (int_rs1, int_rs2, int_rd)
_VIS_OPS = {
    "fzero": (0x060, "f0"), "fzeros": (0x061, "f0"),
    "fone": (0x07e, "f0"), "fones": (0x07f, "f0"),
    "fnot1": (0x06a, "f1_rs1"), "fnot1s": (0x06b, "f1_rs1"),
    "fpack16": (0x03b, "f1_rs2"), "fexpand": (0x04d, "f1_rs2"),
    "fnor": (0x062, "f2"), "fxor": (0x06c, "f2"), "fnand": (0x06e, "f2"),
    "fand": (0x070, "f2"), "fxnor": (0x072, "f2"), "for": (0x07c, "f2"),
    "fpadd16": (0x050, "f2"), "fpadd16s": (0x051, "f2"),
    "fpadd32": (0x052, "f2"), "fpadd32s": (0x053, "f2"),
    "fpsub16": (0x054, "f2"), "fpsub16s": (0x055, "f2"),
    "fpsub32": (0x056, "f2"), "fpsub32s": (0x057, "f2"),
    "fmul8x16": (0x031, "f2"), "fmul8x16au": (0x033, "f2"), "fmul8x16al": (0x035, "f2"),
    "fmuld8sux16": (0x038, "f2"), "fmuld8ulx16": (0x039, "f2"),
    "fpmerge": (0x04b, "f2"), "faligndata": (0x048, "f2"),
    "pdist": (0x03e, "f2"), "bshuffle": (0x04c, "f2"),
    "fcmple16": (0x020, "f2i"), "fcmpne16": (0x022, "f2i"),
    "fcmple32": (0x024, "f2i"), "fcmpne32": (0x026, "f2i"),
    "fcmpgt16": (0x028, "f2i"), "fcmpeq16": (0x02a, "f2i"),
    "fcmpgt32": (0x02c, "f2i"), "fcmpeq32": (0x02e, "f2i"),
    "alignaddr": (0x018, "i2"), "alignaddrl": (0x01a, "i2"),
    "bmask": (0x019, "i2"),
    "edge8": (0x000, "i2"), "edge8n": (0x001, "i2"),
    "edge16": (0x004, "i2"), "edge16n": (0x005, "i2"),
    "edge32": (0x008, "i2"), "edge32n": (0x009, "i2"),
}


def _strip_comments(text: str) -> list[str]:
    out = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise SyntaxError("unterminated /* comment")
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
            continue
        if ch == "!" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            nl = text.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out).splitlines()


def _split_top(s: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth_b = 0
    depth_p = 0
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "[":
            depth_b += 1
            cur.append(ch)
        elif ch == "]":
            depth_b -= 1
            cur.append(ch)
        elif ch == "(":
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p -= 1
            cur.append(ch)
        elif ch == sep and depth_b == 0 and depth_p == 0:
            t = "".join(cur).strip()
            if t:
                parts.append(t)
            cur = []
        else:
            cur.append(ch)
    t = "".join(cur).strip()
    if t:
        parts.append(t)
    return parts


def _parse_c_string(s: str) -> bytes:
    s = s.strip()
    if not (len(s) >= 2 and s[0] == '"' and s[-1] == '"'):
        raise SyntaxError(f"expected quoted string, got {s!r}")
    out = bytearray()
    i = 1
    end = len(s) - 1
    while i < end:
        ch = s[i]
        if ch == "\\" and i + 1 < end:
            nxt = s[i + 1]
            m = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39}
            if nxt in m:
                out.append(m[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < end:
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
        out.append(ord(ch))
        i += 1
    return bytes(out)


class SparcAssembler:
    def __init__(self) -> None:
        self._sources: list[str] = []

    def add_source(self, src: str) -> None:
        self._sources.append(src)

    def _eval_expr(
        self,
        expr: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[int]],
        allow_unresolved: bool = False,
    ) -> int:
        s = expr.strip()
        # Handle %hi(expr) and %lo(expr)
        if s.startswith("%hi(") and s.endswith(")"):
            v = self._eval_expr(s[4:-1], syms, cur_pc, num_labels, allow_unresolved)
            return (v >> 10) & 0x3fffff
        if s.startswith("%lo(") and s.endswith(")"):
            v = self._eval_expr(s[4:-1], syms, cur_pc, num_labels, allow_unresolved)
            return v & 0x3ff

        # Numeric local label: 1f / 1b
        nm = re.fullmatch(r"(\d+)([fb])", s)
        if nm:
            num = int(nm.group(1))
            d = nm.group(2)
            locs = num_labels.get(num, [])
            if d == "f":
                for p in locs:
                    if p > cur_pc:
                        return p
            else:
                for p in reversed(locs):
                    if p <= cur_pc:
                        return p
            if allow_unresolved:
                return 0
            raise ValueError(f"unresolved local label {s!r} at 0x{cur_pc:x}")

        # Character literal
        if len(s) == 3 and s[0] == "'" and s[2] == "'":
            return ord(s[1])

        def repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            if tok == ".":
                return str(cur_pc)
            if tok in syms:
                return str(syms[tok])
            if allow_unresolved:
                return "0"
            raise ValueError(f"undefined symbol {tok!r} in {expr!r}")

        # Replace identifiers (not hex literals)
        tokens = re.findall(r"0[xX][0-9a-fA-F]+|\d+|[A-Za-z_.][A-Za-z0-9_.$]*|<<|>>|[+\-*/%&|^~()]", s)
        rebuilt: list[str] = []
        for tok in tokens:
            if tok == ".":
                rebuilt.append(str(cur_pc))
            elif re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", tok):
                rebuilt.append(str(int(tok, 0)))
            elif re.fullmatch(r"[A-Za-z_.][A-Za-z0-9_.$]*", tok):
                if tok in syms:
                    rebuilt.append(str(syms[tok]))
                elif allow_unresolved:
                    rebuilt.append("0")
                else:
                    raise ValueError(f"undefined symbol {tok!r} in {expr!r}")
            else:
                rebuilt.append(tok)
        tree = ast.parse("".join(rebuilt), mode="eval")

        def ev(node: ast.AST) -> int:
            if isinstance(node, ast.Expression):
                return ev(node.body)
            if isinstance(node, ast.Constant) and isinstance(node.value, int):
                return int(node.value)
            if isinstance(node, ast.UnaryOp):
                v = ev(node.operand)
                if isinstance(node.op, ast.UAdd):
                    return v
                if isinstance(node.op, ast.USub):
                    return -v
                if isinstance(node.op, ast.Invert):
                    return ~v
            if isinstance(node, ast.BinOp):
                l, r = ev(node.left), ev(node.right)
                if isinstance(node.op, ast.Add):
                    return l + r
                if isinstance(node.op, ast.Sub):
                    return l - r
                if isinstance(node.op, ast.Mult):
                    return l * r
                if isinstance(node.op, ast.FloorDiv) or isinstance(node.op, ast.Div):
                    return l // r
                if isinstance(node.op, ast.BitAnd):
                    return l & r
                if isinstance(node.op, ast.BitOr):
                    return l | r
                if isinstance(node.op, ast.BitXor):
                    return l ^ r
                if isinstance(node.op, ast.LShift):
                    return l << r
                if isinstance(node.op, ast.RShift):
                    return l >> r
            raise ValueError(f"unsupported expression {expr!r}")

        return ev(tree)

    def _parse_mem(
        self,
        op: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[int]],
        allow_unresolved: bool,
    ) -> tuple[int, int, int, int | None]:
        """Parse [rs1], [rs1 + rs2], [rs1 + imm], [rs1 - imm], or [rs1 + rs2] asi.
        Returns (rs1, is_imm, val_or_rs2, asi)."""
        s = op.strip()
        m = re.match(r"^\[([^\]]+)\]\s*(.*)$", s)
        if not m:
            raise ValueError(f"expected memory operand [..], got {op!r}")
        inner = m.group(1).strip()
        rest = m.group(2).strip()
        asi: int | None = None
        if rest:
            asi = self._eval_expr(rest, syms, cur_pc, num_labels, allow_unresolved) & 0xff

        # Check pure register [rs1]
        r = _parse_reg(inner)
        if r is not None:
            return r, 1, 0, asi

        # Split at top-level + or -
        depth = 0
        split_idx = -1
        sign = 1
        for idx, ch in enumerate(inner):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and idx > 0 and ch in "+-":
                split_idx = idx
                sign = 1 if ch == "+" else -1
                break

        if split_idx == -1:
            # Pure immediate address [imm] -> [%g0 + imm]
            v = self._eval_expr(inner, syms, cur_pc, num_labels, allow_unresolved)
            return 0, 1, v, asi

        lhs = inner[:split_idx].strip()
        rhs = inner[split_idx + 1:].strip()
        r1 = _parse_reg(lhs)
        if r1 is None:
            raise ValueError(f"expected base register in {op!r}")
        r2 = _parse_reg(rhs)
        if r2 is not None and sign == 1:
            return r1, 0, r2, asi
        v = self._eval_expr(rhs, syms, cur_pc, num_labels, allow_unresolved) * sign
        return r1, 1, v, asi

    def _encode_fmt3(self, op: int, rd: int, op3: int, rs1: int, is_imm: int, val: int) -> int:
        if is_imm:
            return (op << 30) | (rd << 25) | (op3 << 19) | (rs1 << 14) | (1 << 13) | (val & 0x1fff)
        return (op << 30) | (rd << 25) | (op3 << 19) | (rs1 << 14) | (val & 0x1f)

    def _encode_insn(
        self,
        mnem: str,
        raw_ops: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[int]],
        allow_unresolved: bool,
    ) -> list[int]:
        """Encode one SPARC instruction (or synthetic macro) into 1+ 32-bit words."""
        m = mnem.lower()
        ops = _split_top(raw_ops, ",") if raw_ops else []

        def ev(s: str) -> int:
            return self._eval_expr(s, syms, cur_pc, num_labels, allow_unresolved)

        def reg(s: str) -> int:
            r = _parse_reg(s)
            if r is None:
                raise ValueError(f"expected register in {mnem} {raw_ops}, got {s!r}")
            return r

        def freg(s: str) -> int:
            r = _parse_freg(s)
            if r is None:
                raise ValueError(f"expected FP register in {mnem} {raw_ops}, got {s!r}")
            return r

        def reg_or_imm(s: str) -> tuple[int, int]:
            r = _parse_reg(s)
            if r is not None:
                return 0, r
            return 1, ev(s)

        # --- Synthetic / Macro instructions ---
        if m == "nop":
            return [0x01000000]
        if m == "ret":
            return [self._encode_fmt3(2, 0, 0x38, 31, 1, 8)]       # jmpl %i7+8, %g0
        if m == "retl":
            return [self._encode_fmt3(2, 0, 0x38, 15, 1, 8)]       # jmpl %o7+8, %g0
        if m == "stbar":
            return [(2 << 30) | (0x28 << 19) | (15 << 14)]         # 0x8143c000
        if m == "flushw":
            return [(2 << 30) | (0x2b << 19)]                      # 0x81580000
        if m == "membar":
            mask = ev(ops[0]) if ops else 0x0f
            return [(2 << 30) | (0x28 << 19) | (15 << 14) | (1 << 13) | (mask & 0x7f)]
        if m == "clr":
            if len(ops) == 1 and ops[0].startswith("["):
                rs1, is_imm, val, _ = self._parse_mem(ops[0], syms, cur_pc, num_labels, allow_unresolved)
                return [self._encode_fmt3(3, 0, 0x04, rs1, is_imm, val)]
            return [self._encode_fmt3(2, reg(ops[0]), 0x02, 0, 0, 0)]
        if m == "mov":
            # mov src, dst (also accepts %y/%psr/%wim/%tbr/%ccr!)
            src_s = ops[0].strip().lower()
            dst_s = ops[1].strip().lower()
            if src_s in ("%y", "%psr", "%wim", "%tbr", "%ccr"):
                return self._encode_insn("rd", raw_ops, syms, cur_pc, num_labels, allow_unresolved)
            if dst_s in ("%y", "%psr", "%wim", "%tbr", "%ccr"):
                is_i, v = reg_or_imm(ops[0])
                rd_map = {"%y": (0x30, 0), "%ccr": (0x30, 2), "%psr": (0x31, 0), "%wim": (0x32, 0), "%tbr": (0x33, 0)}
                op3, rd = rd_map[dst_s]
                return [self._encode_fmt3(2, rd, op3, 0, is_i, v)]
            is_i, v = reg_or_imm(ops[0])
            return [self._encode_fmt3(2, reg(ops[1]), 0x02, 0, is_i, v)]
        if m == "cmp":
            is_i, v = reg_or_imm(ops[1])
            return [self._encode_fmt3(2, 0, 0x14, reg(ops[0]), is_i, v)]
        if m == "tst":
            return [self._encode_fmt3(2, 0, 0x12, 0, 0, reg(ops[0]))]
        if m == "neg":
            rs2 = reg(ops[0])
            rd = reg(ops[1]) if len(ops) == 2 else rs2
            return [self._encode_fmt3(2, rd, 0x04, 0, 0, rs2)]
        if m == "not":
            rs1 = reg(ops[0])
            rd = reg(ops[1]) if len(ops) == 2 else rs1
            return [self._encode_fmt3(2, rd, 0x07, rs1, 0, 0)]
        if m == "inc":
            val = ev(ops[0]) if len(ops) == 2 else 1
            rd = reg(ops[-1])
            return [self._encode_fmt3(2, rd, 0x00, rd, 1, val)]
        if m == "dec":
            val = ev(ops[0]) if len(ops) == 2 else 1
            rd = reg(ops[-1])
            return [self._encode_fmt3(2, rd, 0x04, rd, 1, val)]
        if m == "set":
            # Always emit 2 words (sethi + or) so layout is fixed-size across passes!
            v = ev(ops[0]) & 0xffffffff
            rd = reg(ops[1])
            return [
                (rd << 25) | (4 << 22) | ((v >> 10) & 0x3fffff),
                self._encode_fmt3(2, rd, 0x02, rd, 1, v & 0x3ff),
            ]
        if m == "ldaddr":
            # PIC helper: ldaddr sym, rd -> rd = %l7 + (sym - _image_start) (3 words)
            delta = (ev(ops[0]) - syms.get("_image_start", 0)) & 0xffffffff
            rd = reg(ops[1])
            return [
                (rd << 25) | (4 << 22) | ((delta >> 10) & 0x3fffff),
                self._encode_fmt3(2, rd, 0x02, rd, 1, delta & 0x3ff),
                self._encode_fmt3(2, rd, 0x00, 23, 0, rd),  # add %l7, rd, rd
            ]
        if m == "jmp":
            rs1, is_imm, val, _ = self._parse_mem(f"[{ops[0]}]" if not ops[0].startswith("[") else ops[0],
                                                  syms, cur_pc, num_labels, allow_unresolved)
            return [self._encode_fmt3(2, 0, 0x38, rs1, is_imm, val)]

        # --- Format 1: CALL ---
        if m == "call":
            if len(ops) == 1:
                r = _parse_reg(ops[0])
                if r is not None:
                    return [self._encode_fmt3(2, 15, 0x38, r, 1, 0)]  # jmpl reg, %o7
                target = ev(ops[0])
                disp = target - cur_pc
                return [(1 << 30) | ((disp >> 2) & 0x3fffffff)]
            raise ValueError(f"bad call: {raw_ops}")

        # --- Format 2: SETHI ---
        if m == "sethi":
            imm = ev(ops[0])
            rd = reg(ops[1])
            return [(rd << 25) | (4 << 22) | (imm & 0x3fffff)]

        # --- Format 2: Bicc / FBfcc / V9 BPcc / FBPcc / BPr ---
        # Split suffixes like ",a", ",pt", ",pn"
        parts = m.split(",")
        base_m = parts[0]
        annul = 1 if "a" in parts[1:] else 0
        pred = 0 if "pn" in parts[1:] else 1

        if base_m in _BICC:
            cond = _BICC[base_m]
            if len(ops) == 2 and ops[0].strip().lower() in ("%icc", "%xcc"):
                # V9 BPcc
                cc1 = 1 if ops[0].strip().lower() == "%xcc" else 0
                disp = ev(ops[1]) - cur_pc
                return [(annul << 29) | (cond << 25) | (1 << 22) | (cc1 << 21) | (pred << 19) | ((disp >> 2) & 0x7ffff)]
            disp = ev(ops[0]) - cur_pc
            return [(annul << 29) | (cond << 25) | (2 << 22) | ((disp >> 2) & 0x3fffff)]

        if base_m in _FBFCC:
            cond = _FBFCC[base_m]
            if len(ops) == 2 and ops[0].strip().lower().startswith("%fcc"):
                fcc = int(ops[0].strip().lower()[4:])
                disp = ev(ops[1]) - cur_pc
                return [(annul << 29) | (cond << 25) | (5 << 22) | (fcc << 20) | (pred << 19) | ((disp >> 2) & 0x7ffff)]
            disp = ev(ops[0]) - cur_pc
            return [(annul << 29) | (cond << 25) | (6 << 22) | ((disp >> 2) & 0x3fffff)]

        if base_m.startswith("br") and base_m[2:] in _RCOND:
            rc = _RCOND[base_m[2:]]
            r1 = reg(ops[0])
            d = (ev(ops[1]) - cur_pc) >> 2
            d16 = d & 0xffff
            return [
                (annul << 29) | (rc << 25) | (3 << 22) | (((d16 >> 14) & 3) << 20)
                | (pred << 19) | (r1 << 14) | (d16 & 0x3fff)
            ]

        # --- Format 3: ALU ---
        if m in _ALU_OP3:
            op3 = _ALU_OP3[m]
            r1 = reg(ops[0])
            is_i, v = reg_or_imm(ops[1])
            rd = reg(ops[2])
            return [self._encode_fmt3(2, rd, op3, r1, is_i, v)]

        # --- Format 3: Shifts (SLL/SRL/SRA + V9 SLLX/SRLX/SRAX) ---
        if m in _SHIFT_OP3:
            op3, xbit = _SHIFT_OP3[m]
            r1 = reg(ops[0])
            is_i, v = reg_or_imm(ops[1])
            rd = reg(ops[2])
            if is_i:
                mask = 0x3f if xbit else 0x1f
                return [(2 << 30) | (rd << 25) | (op3 << 19) | (r1 << 14) | (1 << 13) | (xbit << 12) | (v & mask)]
            return [(2 << 30) | (rd << 25) | (op3 << 19) | (r1 << 14) | (xbit << 12) | (v & 0x1f)]

        # --- V9 POPC ---
        if m == "popc":
            is_i, v = reg_or_imm(ops[0])
            rd = reg(ops[1])
            return [self._encode_fmt3(2, rd, 0x2e, 0, is_i, v)]

        # --- V9 MOVr (movrz/movrlez/movrlz/movrnz/movrgz/movrgez) ---
        if m.startswith("movr") and m[4:] in _RCOND:
            rc = _RCOND[m[4:]]
            r1 = reg(ops[0])
            is_i, v = reg_or_imm(ops[1])
            rd = reg(ops[2])
            low = (v & 0x3ff) if is_i else (v & 0x1f)
            return [(2 << 30) | (rd << 25) | (0x2f << 19) | (r1 << 14) | (is_i << 13) | (rc << 10) | low]

        # --- V9 MOVcc ---
        if m.startswith("mov") and len(ops) == 3:
            cc_name = m[3:]
            cc_reg = ops[0].strip().lower()
            is_i, v = reg_or_imm(ops[1])
            rd = reg(ops[2])
            if cc_reg in ("%icc", "%xcc") and cc_name in _MOVCC_ICC:
                cond = _MOVCC_ICC[cc_name]
                cc2, cc1, cc0 = 1, (1 if cc_reg == "%xcc" else 0), 0
            elif cc_reg.startswith("%fcc") and cc_name in _MOVCC_FCC:
                cond = _MOVCC_FCC[cc_name]
                fcc = int(cc_reg[4:])
                cc2, cc1, cc0 = 0, (fcc >> 1) & 1, fcc & 1
            else:
                raise ValueError(f"bad movcc: {mnem} {raw_ops}")
            low = (v & 0x7ff) if is_i else (v & 0x1f)
            return [
                (2 << 30) | (rd << 25) | (0x2c << 19) | (cc2 << 18) | (cond << 14)
                | (is_i << 13) | (cc1 << 12) | (cc0 << 11) | low
            ]

        # --- SAVE / RESTORE ---
        if m in ("save", "restore"):
            op3 = 0x3c if m == "save" else 0x3d
            if not ops:
                return [self._encode_fmt3(2, 0, op3, 0, 0, 0)]
            r1 = reg(ops[0])
            is_i, v = reg_or_imm(ops[1])
            rd = reg(ops[2])
            return [self._encode_fmt3(2, rd, op3, r1, is_i, v)]

        # --- JMPL / RETT / FLUSH ---
        if m == "jmpl":
            rs1, is_imm, val, _ = self._parse_mem(f"[{ops[0]}]" if not ops[0].startswith("[") else ops[0],
                                                  syms, cur_pc, num_labels, allow_unresolved)
            rd = reg(ops[1])
            return [self._encode_fmt3(2, rd, 0x38, rs1, is_imm, val)]

        if m in ("rett", "flush", "iflush"):
            op3 = 0x39 if m == "rett" else 0x3b
            s = ops[0] if ops[0].startswith("[") else f"[{ops[0]}]"
            rs1, is_imm, val, _ = self._parse_mem(s, syms, cur_pc, num_labels, allow_unresolved)
            return [self._encode_fmt3(2, 0, op3, rs1, is_imm, val)]

        # --- Ticc (software trap) ---
        if m in _TICC:
            cond = _TICC[m]
            # Accept: ta 0x10  OR  ta %g0 + 0x10  OR  ta %icc, 0x10
            arg = ops[-1].strip()
            if "+" in arg or _parse_reg(arg) is not None:
                rs1, is_imm, val, _ = self._parse_mem(f"[{arg}]", syms, cur_pc, num_labels, allow_unresolved)
            else:
                rs1, is_imm, val = 0, 1, ev(arg)
            low = (val & 0x7f) if is_imm else (val & 0x1f)
            return [(2 << 30) | (cond << 25) | (0x3a << 19) | (rs1 << 14) | (is_imm << 13) | low]

        # --- RD / WR special registers (%y, %psr, %wim, %tbr, %ccr, %tick, %fprs, %gsr, %asrN) ---
        if m == "rd":
            src = ops[0].strip().lower()
            rd = reg(ops[1])
            asr_map = {"%y": 0, "%ccr": 2, "%asi": 3, "%tick": 4, "%fprs": 6, "%gsr": 19}
            if src in asr_map:
                return [(2 << 30) | (rd << 25) | (0x28 << 19) | (asr_map[src] << 14)]
            if src == "%psr":
                return [(2 << 30) | (rd << 25) | (0x29 << 19)]
            if src == "%wim":
                return [(2 << 30) | (rd << 25) | (0x2a << 19)]
            if src == "%tbr":
                return [(2 << 30) | (rd << 25) | (0x2b << 19)]
            if src.startswith("%asr") and src[4:].isdigit():
                return [(2 << 30) | (rd << 25) | (0x28 << 19) | (int(src[4:]) << 14)]
            raise ValueError(f"bad rd: {raw_ops}")

        if m == "wr":
            r1 = reg(ops[0])
            if len(ops) == 2:
                is_i, v = 0, 0
                dst = ops[1].strip().lower()
            else:
                is_i, v = reg_or_imm(ops[1])
                dst = ops[2].strip().lower()
            asr_map = {"%y": 0, "%ccr": 2, "%asi": 3, "%fprs": 6, "%gsr": 19}
            if dst in asr_map:
                return [self._encode_fmt3(2, asr_map[dst], 0x30, r1, is_i, v)]
            if dst == "%psr":
                return [self._encode_fmt3(2, 0, 0x31, r1, is_i, v)]
            if dst == "%wim":
                return [self._encode_fmt3(2, 0, 0x32, r1, is_i, v)]
            if dst == "%tbr":
                return [self._encode_fmt3(2, 0, 0x33, r1, is_i, v)]
            if dst.startswith("%asr") and dst[4:].isdigit():
                return [self._encode_fmt3(2, int(dst[4:]), 0x30, r1, is_i, v)]
            raise ValueError(f"bad wr: {raw_ops}")

        # --- Loads & Stores (Format 3, op = 3) ---
        if m in _LD_OP3:
            # Handle FP loads written as ld [%addr], %fN or ld [%addr], %fsr
            dst_s = ops[1].strip().lower()
            rs1, is_imm, val, _ = self._parse_mem(ops[0], syms, cur_pc, num_labels, allow_unresolved)
            if dst_s == "%fsr":
                return [self._encode_fmt3(3, 0, 0x21, rs1, is_imm, val)]
            fr = _parse_freg(dst_s)
            if fr is not None:
                op3 = 0x23 if m == "ldd" else 0x20
                return [self._encode_fmt3(3, fr, op3, rs1, is_imm, val)]
            return [self._encode_fmt3(3, reg(ops[1]), _LD_OP3[m], rs1, is_imm, val)]

        if m in _LDA_OP3:
            rs1, is_imm, val, asi = self._parse_mem(ops[0], syms, cur_pc, num_labels, allow_unresolved)
            if asi is None:
                raise ValueError(f"{m} requires ASI: {raw_ops}")
            if is_imm and val != 0:
                raise ValueError(f"{m} cannot use immediate offset with ASI")
            rs2 = 0 if is_imm else val
            return [(3 << 30) | (reg(ops[1]) << 25) | (_LDA_OP3[m] << 19) | (rs1 << 14) | (asi << 5) | (rs2 & 0x1f)]

        if m in _ST_OP3:
            src_s = ops[0].strip().lower()
            rs1, is_imm, val, _ = self._parse_mem(ops[1], syms, cur_pc, num_labels, allow_unresolved)
            if src_s == "%fsr":
                return [self._encode_fmt3(3, 0, 0x25, rs1, is_imm, val)]
            fr = _parse_freg(src_s)
            if fr is not None:
                op3 = 0x27 if m == "std" else 0x24
                return [self._encode_fmt3(3, fr, op3, rs1, is_imm, val)]
            return [self._encode_fmt3(3, reg(ops[0]), _ST_OP3[m], rs1, is_imm, val)]

        if m in _STA_OP3:
            rs1, is_imm, val, asi = self._parse_mem(ops[1], syms, cur_pc, num_labels, allow_unresolved)
            if asi is None:
                raise ValueError(f"{m} requires ASI: {raw_ops}")
            if is_imm and val != 0:
                raise ValueError(f"{m} cannot use immediate offset with ASI")
            rs2 = 0 if is_imm else val
            return [(3 << 30) | (reg(ops[0]) << 25) | (_STA_OP3[m] << 19) | (rs1 << 14) | (asi << 5) | (rs2 & 0x1f)]

        # --- V9 CAS / CASA / CASX / CASXA ---
        if m in ("cas", "casa", "casx", "casxa"):
            rs1, is_imm, val, asi = self._parse_mem(ops[0], syms, cur_pc, num_labels, allow_unresolved)
            if not (is_imm and val == 0):
                raise ValueError(f"{m} expects [rs1]: {raw_ops}")
            if m in ("cas", "casx"):
                asi = 0x80  # ASI_PRIMARY
            elif asi is None:
                raise ValueError(f"{m} expects [rs1] asi: {raw_ops}")
            op3 = 0x3e if m in ("casx", "casxa") else 0x3c
            rs2 = reg(ops[1])
            rd = reg(ops[2])
            return [(3 << 30) | (rd << 25) | (op3 << 19) | (rs1 << 14) | (asi << 5) | rs2]

        # --- UltraSPARC VIS 1 & VIS 2 (op=2, op3=0x36 IMPDEP1) ---
        if m in _VIS_OPS:
            opf, form = _VIS_OPS[m]
            if form == "f0":
                return [(2 << 30) | (freg(ops[0]) << 25) | (0x36 << 19) | (opf << 5)]
            if form == "f1_rs1":
                return [(2 << 30) | (freg(ops[1]) << 25) | (0x36 << 19) | (freg(ops[0]) << 14) | (opf << 5)]
            if form == "f1_rs2":
                return [(2 << 30) | (freg(ops[1]) << 25) | (0x36 << 19) | (opf << 5) | freg(ops[0])]
            if form == "f2":
                return [(2 << 30) | (freg(ops[2]) << 25) | (0x36 << 19) | (freg(ops[0]) << 14) | (opf << 5) | freg(ops[1])]
            if form == "f2i":
                return [(2 << 30) | (reg(ops[2]) << 25) | (0x36 << 19) | (freg(ops[0]) << 14) | (opf << 5) | freg(ops[1])]
            if form == "i2":
                return [(2 << 30) | (reg(ops[2]) << 25) | (0x36 << 19) | (reg(ops[0]) << 14) | (opf << 5) | reg(ops[1])]

        # --- FPop1 (op3 = 0x34) ---
        if m in _FPOP1:
            opf, nops = _FPOP1[m]
            if nops == 2:
                f2 = freg(ops[0])
                fd = freg(ops[1])
                return [(2 << 30) | (fd << 25) | (0x34 << 19) | (opf << 5) | f2]
            f1 = freg(ops[0])
            f2 = freg(ops[1])
            fd = freg(ops[2])
            return [(2 << 30) | (fd << 25) | (0x34 << 19) | (f1 << 14) | (opf << 5) | f2]

        # --- FPop2 Compares (op3 = 0x35) ---
        if m in _FPOP2_CMP:
            opf = _FPOP2_CMP[m]
            if len(ops) == 3 and ops[0].strip().lower().startswith("%fcc"):
                fcc = int(ops[0].strip().lower()[4:])
                f1, f2 = freg(ops[1]), freg(ops[2])
            else:
                fcc = 0
                f1, f2 = freg(ops[0]), freg(ops[1])
            return [(2 << 30) | (fcc << 25) | (0x35 << 19) | (f1 << 14) | (opf << 5) | f2]

        # --- V9 FMOVcc (fmovs<cc> / fmovd<cc>) & FMOVr (fmovrs<rc> / fmovrd<rc>) ---
        if m.startswith("fmovrs") or m.startswith("fmovrd"):
            is_d = m.startswith("fmovrd")
            rc = _RCOND[m[6:]]
            r1 = reg(ops[0])
            f2 = freg(ops[1])
            fd = freg(ops[2])
            opf_low = 0x26 if is_d else 0x25
            return [(2 << 30) | (fd << 25) | (0x35 << 19) | (r1 << 14) | (rc << 10) | (opf_low << 5) | f2]

        if (m.startswith("fmovs") or m.startswith("fmovd")) and len(ops) == 3:
            is_d = m.startswith("fmovd")
            cc_name = m[5:]
            cc_reg = ops[0].strip().lower()
            f2 = freg(ops[1])
            fd = freg(ops[2])
            if cc_reg in ("%icc", "%xcc") and cc_name in _MOVCC_ICC:
                cond = _MOVCC_ICC[cc_name]
                opf_cc = 6 if cc_reg == "%xcc" else 4
            elif cc_reg.startswith("%fcc") and cc_name in _MOVCC_FCC:
                cond = _MOVCC_FCC[cc_name]
                opf_cc = int(cc_reg[4:])
            else:
                raise ValueError(f"bad fmovcc: {mnem} {raw_ops}")
            opf_low = 0x02 if is_d else 0x01
            return [(2 << 30) | (fd << 25) | (0x35 << 19) | (cond << 14) | (opf_cc << 11) | (opf_low << 5) | f2]

        raise ValueError(f"unknown SPARC instruction: {mnem!r} ops={raw_ops!r}")

    def assemble(self) -> AsmImage:
        sections: dict[str, list[tuple[str, Any]]] = {
            ".text": [], ".rodata": [], ".data": [], ".bss": [],
        }
        cur_sec = ".text"

        for src in self._sources:
            for raw in _strip_comments(src):
                s = raw.strip()
                if not s:
                    continue
                for line in _split_top(s, ";"):
                    if not line:
                        continue
                    while True:
                        lm = re.match(r"^([A-Za-z_.][A-Za-z0-9_.$]*|\d+):\s*(.*)$", line)
                        if not lm:
                            break
                        sections[cur_sec].append(("label", lm.group(1)))
                        line = lm.group(2).strip()
                    if not line:
                        continue
                    if line.startswith("."):
                        parts = line.split(None, 1)
                        d = parts[0].lower()
                        arg = parts[1].strip() if len(parts) > 1 else ""
                        if d in (".text", ".rodata", ".data", ".bss"):
                            cur_sec = d
                        elif d == ".section":
                            sn = arg.split(",")[0].strip().strip('"')
                            if sn.startswith(".rodata"):
                                cur_sec = ".rodata"
                            elif sn.startswith(".data"):
                                cur_sec = ".data"
                            elif sn.startswith(".bss"):
                                cur_sec = ".bss"
                            else:
                                cur_sec = ".text"
                        elif d in (".globl", ".global", ".type", ".size", ".file", ".ident", ".register"):
                            pass
                        elif d in (".align", ".p2align", ".balign"):
                            n = int(arg.split(",")[0].strip(), 0)
                            al = n if d == ".balign" else (1 << n)
                            sections[cur_sec].append(("align", al))
                        elif d == ".org":
                            sections[cur_sec].append(("org", arg))
                        elif d in (".byte", ".2byte", ".half", ".short", ".4byte", ".word", ".long", ".8byte", ".quad", ".xword"):
                            sz = {
                                ".byte": 1, ".2byte": 2, ".half": 2, ".short": 2,
                                ".4byte": 4, ".word": 4, ".long": 4,
                                ".8byte": 8, ".quad": 8, ".xword": 8,
                            }[d]
                            sections[cur_sec].append(("data", (sz, _split_top(arg, ","))))
                        elif d in (".ascii", ".asciz", ".string"):
                            b = _parse_c_string(arg)
                            if d != ".ascii":
                                b += b"\x00"
                            sections[cur_sec].append(("bytes", b))
                        elif d in (".space", ".skip", ".zero"):
                            sp = _split_top(arg, ",")
                            cnt = int(sp[0], 0)
                            fill = int(sp[1], 0) if len(sp) > 1 else 0
                            sections[cur_sec].append(("space", (cnt, fill)))
                        else:
                            raise ValueError(f"unsupported directive {d!r} in {line!r}")
                    else:
                        parts = line.split(None, 1)
                        mnem = parts[0]
                        ops = parts[1].strip() if len(parts) > 1 else ""
                        sections[cur_sec].append(("insn", (mnem, ops)))

        # Pass 1: layout all sections sequentially (.text, .rodata, .data, .bss)
        syms: dict[str, int] = {"_image_start": 0}
        num_labels: dict[int, list[int]] = {}
        sec_order = [".text", ".rodata", ".data", ".bss"]
        pc = 0
        for sec in sec_order:
            pc = (pc + 7) & ~7
            for kind, val in sections[sec]:
                if kind == "label":
                    if val.isdigit():
                        num_labels.setdefault(int(val), []).append(pc)
                    else:
                        syms[val] = pc
                elif kind == "align":
                    pc = (pc + val - 1) & ~(val - 1)
                elif kind == "org":
                    target = self._eval_expr(val, syms, pc, num_labels, allow_unresolved=True)
                    if target < pc:
                        raise ValueError(f".org 0x{target:x} behind pc 0x{pc:x}")
                    pc = target
                elif kind == "bytes":
                    pc += len(val)
                elif kind == "space":
                    pc += val[0]
                elif kind == "data":
                    sz, items = val
                    pc += sz * len(items)
                elif kind == "insn":
                    mnem, ops = val
                    words = self._encode_insn(mnem, ops, syms, pc, num_labels, allow_unresolved=True)
                    pc += 4 * len(words)
            if sec == ".data":
                syms["_edata"] = pc
        syms["_end"] = pc

        # Pass 2: emit bytes + relocs32 / relocs64
        data = bytearray()
        relocs32: list[int] = []
        relocs64: list[int] = []
        listing: list[str] = []
        bss_start = 0

        for sec in sec_order:
            pad = ((len(data) + 7) & ~7) - len(data)
            if sec != ".bss":
                data.extend(b"\x00" * pad)
            else:
                bss_start = (len(data) + 7) & ~7
                pc = bss_start
                continue
            for kind, val in sections[sec]:
                cur = len(data)
                if kind == "label":
                    if not val.isdigit():
                        listing.append(f"{cur:08x} <{val}>:")
                elif kind == "align":
                    al = val
                    p = ((cur + al - 1) & ~(al - 1)) - cur
                    data.extend(b"\x00" * p)
                elif kind == "org":
                    target = self._eval_expr(val, syms, cur, num_labels, allow_unresolved=False)
                    data.extend(b"\x00" * (target - cur))
                elif kind == "bytes":
                    data.extend(val)
                elif kind == "space":
                    cnt, fill = val
                    data.extend(bytes([fill & 0xff]) * cnt)
                elif kind == "data":
                    sz, items = val
                    for it in items:
                        v = self._eval_expr(it, syms, len(data), num_labels, allow_unresolved=False)
                        # Record 32-bit or 64-bit relocation if item is a plain symbol reference
                        if re.fullmatch(r"[A-Za-z_.][A-Za-z0-9_.$]*", it.strip()) and it.strip() in syms:
                            if sz == 4:
                                relocs32.append(len(data))
                            elif sz == 8:
                                relocs64.append(len(data))
                        fmt = {1: ">B", 2: ">H", 4: ">I", 8: ">Q"}[sz]
                        mask = (1 << (sz * 8)) - 1
                        data.extend(struct.pack(fmt, v & mask))
                elif kind == "insn":
                    mnem, ops = val
                    words = self._encode_insn(mnem, ops, syms, cur, num_labels, allow_unresolved=False)
                    for wi, w in enumerate(words):
                        listing.append(f"{cur + wi * 4:08x}: {w:08x}  {mnem}\t{ops}" if wi == 0 else f"{cur + wi * 4:08x}: {w:08x}")
                        data.extend(struct.pack(">I", w & 0xffffffff))

        # BSS size
        bss_end = bss_start
        for kind, val in sections[".bss"]:
            if kind == "align":
                bss_end = (bss_end + val - 1) & ~(val - 1)
            elif kind == "space":
                bss_end += val[0]
            elif kind == "data":
                bss_end += val[0] * len(val[1])
        bss_size = bss_end - len(data)
        return AsmImage(data=data, bss_size=max(0, bss_size), relocs32=relocs32, relocs64=relocs64, symbols=syms, listing=listing)
