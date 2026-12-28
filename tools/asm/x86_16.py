"""
Self-contained 16-bit x86 assembler for opcode-gym (MIT License).

Supports Intel 8086 / 8088, 80186 / 80188, NEC V20 / V30, Intel 80286
(Real & Protected Mode), and Intel 8087 / 80287 x87 FPU instructions.

Memory model: Small / Split-I&D 16-bit:
  - `.text`              -> `code` bytearray (CS, up to 64 KiB)
  - `.rodata` + `.data`  -> `data` bytearray (DS = ES = SS, up to 64 KiB)
  - `.bss`               -> `bss_size` immediately following `data` in DS

Encodings cross-checked bit-for-bit against GNU `as` (`.code16`) in
test/test_asm_x86_16.py.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import re
import struct
from typing import Any


@dataclass
class X86Image:
    code: bytearray
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    sym_seg: dict[str, str]   # "code" or "data"
    listing: list[str]


_REG8 = {"al": 0, "cl": 1, "dl": 2, "bl": 3, "ah": 4, "ch": 5, "dh": 6, "bh": 7}
_REG16 = {"ax": 0, "cx": 1, "dx": 2, "bx": 3, "sp": 4, "bp": 5, "si": 6, "di": 7}
_SREG = {"es": 0, "cs": 1, "ss": 2, "ds": 3}
_SEG_PREFIX = {"es": 0x26, "cs": 0x2e, "ss": 0x36, "ds": 0x3e}

# 16-bit ModRM effective-address register combinations (sorted canonical tuples)
_RM16_BASES = {
    ("bx", "si"): 0,
    ("bx", "di"): 1,
    ("bp", "si"): 2,
    ("bp", "di"): 3,
    ("si",):      4,
    ("di",):      5,
    ("bp",):      6,
    ("bx",):      7,
}

# Condition codes for Jcc (0x70 + cc)
_JCC = {
    "jo": 0x0, "jno": 0x1,
    "jb": 0x2, "jc": 0x2, "jnae": 0x2,
    "jae": 0x3, "jnb": 0x3, "jnc": 0x3,
    "je": 0x4, "jz": 0x4,
    "jne": 0x5, "jnz": 0x5,
    "jbe": 0x6, "jna": 0x6,
    "ja": 0x7, "jnbe": 0x7,
    "js": 0x8, "jns": 0x9,
    "jp": 0xa, "jpe": 0xa,
    "jnp": 0xb, "jpo": 0xb,
    "jl": 0xc, "jnge": 0xc,
    "jge": 0xd, "jnl": 0xd,
    "jle": 0xe, "jng": 0xe,
    "jg": 0xf, "jnle": 0xf,
}

# Group 1 ALU ops: (base_op, /ext)
_ALU_OPS = {
    "add": (0x00, 0),
    "or":  (0x08, 1),
    "adc": (0x10, 2),
    "sbb": (0x18, 3),
    "and": (0x20, 4),
    "sub": (0x28, 5),
    "xor": (0x30, 6),
    "cmp": (0x38, 7),
}

# Group 2 Shift/Rotate ops: /ext
_SHIFT_OPS = {
    "rol": 0, "ror": 1, "rcl": 2, "rcr": 3,
    "shl": 4, "sal": 4, "shr": 5, "sar": 7,
}

# Group 3 Unary/Mul/Div ops: /ext
_GRP3_OPS = {"not": 2, "neg": 3, "mul": 4, "imul": 5, "div": 6, "idiv": 7}

# Fixed 1-byte / 2-byte no-operand instructions
_NOARG_OPS: dict[str, bytes] = {
    "nop":     b"\x90",
    "cbw":     b"\x98",
    "cwd":     b"\x99",
    "wait":    b"\x9b",
    "fwait":   b"\x9b",
    "pushf":   b"\x9c",
    "popf":    b"\x9d",
    "sahf":    b"\x9e",
    "lahf":    b"\x9f",
    "movsb":   b"\xa4",
    "movsw":   b"\xa5",
    "cmpsb":   b"\xa6",
    "cmpsw":   b"\xa7",
    "stosb":   b"\xaa",
    "stosw":   b"\xab",
    "lodsb":   b"\xac",
    "lodsw":   b"\xad",
    "scasb":   b"\xae",
    "scasw":   b"\xaf",
    "retn":    b"\xc3",
    "ret":     b"\xc3",
    "retf":    b"\xcb",
    "int3":    b"\xcc",
    "into":    b"\xce",
    "iret":    b"\xcf",
    "salc":    b"\xd6",
    "xlat":    b"\xd7",
    "xlatb":   b"\xd7",
    "hlt":     b"\xf4",
    "cmc":     b"\xf5",
    "clc":     b"\xf8",
    "stc":     b"\xf9",
    "cli":     b"\xfa",
    "sti":     b"\xfb",
    "cld":     b"\xfc",
    "std":     b"\xfd",
    "daa":     b"\x27",
    "das":     b"\x2f",
    "aaa":     b"\x37",
    "aas":     b"\x3f",
    # 80186+
    "pusha":   b"\x60",
    "popa":    b"\x61",
    "insb":    b"\x6c",
    "insw":    b"\x6d",
    "outsb":   b"\x6e",
    "outsw":   b"\x6f",
    "leave":   b"\xc9",
    # 80286
    "clts":       b"\x0f\x06",
    "loadall286": b"\x0f\x05",
    # NEC V20/V30
    "add4s":   b"\x0f\x20",
    "sub4s":   b"\x0f\x22",
    "cmp4s":   b"\x0f\x26",
    # 8087 / 80287 x87 FPU no-arg
    "fnop":    b"\xd9\xd0",
    "fchs":    b"\xd9\xe0",
    "fabs":    b"\xd9\xe1",
    "ftst":    b"\xd9\xe4",
    "fxam":    b"\xd9\xe5",
    "fld1":    b"\xd9\xe8",
    "fldl2t":  b"\xd9\xe9",
    "fldl2e":  b"\xd9\xea",
    "fldpi":   b"\xd9\xeb",
    "fldlg2":  b"\xd9\xec",
    "fldln2":  b"\xd9\xed",
    "fldz":    b"\xd9\xee",
    "f2xm1":   b"\xd9\xf0",
    "fyl2x":   b"\xd9\xf1",
    "fptan":   b"\xd9\xf2",
    "fpatan":  b"\xd9\xf3",
    "fxtract": b"\xd9\xf4",
    "fdecstp": b"\xd9\xf6",
    "fincstp": b"\xd9\xf7",
    "fprem":   b"\xd9\xf8",
    "fyl2xp1": b"\xd9\xf9",
    "fsqrt":   b"\xd9\xfa",
    "frndint": b"\xd9\xfc",
    "fscale":  b"\xd9\xfd",
    "feni":    b"\x9b\xdb\xe0",
    "fneni":   b"\xdb\xe0",
    "fdisi":   b"\x9b\xdb\xe1",
    "fndisi":  b"\xdb\xe1",
    "fclex":   b"\x9b\xdb\xe2",
    "fnclex":  b"\xdb\xe2",
    "finit":   b"\x9b\xdb\xe3",
    "fninit":  b"\xdb\xe3",
    "fnsetpm": b"\xdb\xe4",
    "fsetpm":  b"\x9b\xdb\xe4",
    "fcompp":  b"\xde\xd9",
}

_PREFIXES = {
    "rep": 0xf3, "repe": 0xf3, "repz": 0xf3,
    "repne": 0xf2, "repnz": 0xf2,
    "lock": 0xf0,
    "es": 0x26, "cs": 0x2e, "ss": 0x36, "ds": 0x3e,
}


def _remove_block_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        if in_str:
            ch = text[i]
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if text[i] == '"':
            in_str = True
            out.append('"')
            i += 1
            continue
        if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise SyntaxError("unterminated /* comment")
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _strip_comments(line: str) -> str:
    out: list[str] = []
    in_str = False
    esc = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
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
        if ch == "#":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth_b = 0
    depth_p = 0
    in_str = False
    esc = False
    for ch in text:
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
            s = "".join(cur).strip()
            if s:
                parts.append(s)
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    if s:
        parts.append(s)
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
            esc_map = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39}
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < end:
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
        out.append(ord(ch))
        i += 1
    return bytes(out)


@dataclass
class _Op:
    kind: str               # "r8", "r16", "sreg", "st", "mem", "imm", "far"
    reg: int = 0            # register number / st(i) index
    size: int = 0           # explicit size in bytes (1, 2, 4, 6, 8, 10) or 0
    seg_prefix: int | None = None
    rm: int = 0             # 3-bit rm for mem
    mod: int = 0            # 2-bit mod for mem
    disp: int = 0           # disp8/disp16 for mem
    disp_bytes: int = 0
    val: int = 0            # imm value (or off for far)
    seg_val: int = 0        # seg for far
    is_sym: bool = False


class X86_16Assembler:
    def __init__(self) -> None:
        self._sources: list[str] = []

    def add_source(self, src: str) -> None:
        self._sources.append(src)

    @staticmethod
    def _safe_eval_int(s: str) -> int:
        node = ast.parse(s, mode="eval").body

        def _ev(n: ast.AST) -> int:
            if isinstance(n, ast.Constant) and isinstance(n.value, int):
                return int(n.value)
            if isinstance(n, ast.UnaryOp):
                v = _ev(n.operand)
                if isinstance(n.op, ast.UAdd):
                    return +v
                if isinstance(n.op, ast.USub):
                    return -v
                if isinstance(n.op, ast.Invert):
                    return ~v
            if isinstance(n, ast.BinOp):
                a, b = _ev(n.left), _ev(n.right)
                if isinstance(n.op, ast.Add):
                    return a + b
                if isinstance(n.op, ast.Sub):
                    return a - b
                if isinstance(n.op, ast.Mult):
                    return a * b
                if isinstance(n.op, (ast.FloorDiv, ast.Div)):
                    return a // b
                if isinstance(n.op, ast.Mod):
                    return a % b
                if isinstance(n.op, ast.LShift):
                    return a << b
                if isinstance(n.op, ast.RShift):
                    return a >> b
                if isinstance(n.op, ast.BitAnd):
                    return a & b
                if isinstance(n.op, ast.BitOr):
                    return a | b
                if isinstance(n.op, ast.BitXor):
                    return a ^ b
            raise ValueError(f"unsupported expression AST in {s!r}")

        return _ev(node)

    def _eval_expr(
        self,
        expr: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[tuple[int, int]]],
        cur_idx: int,
        allow_unresolved: bool,
    ) -> tuple[int, bool]:
        expr = expr.strip()
        if expr in (".", "$"):
            return cur_pc, True
        tokens = re.findall(r"[A-Za-z_.][A-Za-z0-9_.$]*|\d+[fb]|0x[0-9a-fA-F]+|0b[01]+|\d+|<<|>>|[+\-*/%&|^~()$]", expr)
        if not tokens:
            raise ValueError(f"empty expression: {expr!r}")
        out_tokens: list[str] = []
        has_sym = False
        for tok in tokens:
            if tok == "$":
                out_tokens.append(str(cur_pc))
                has_sym = True
            elif tok in ("+", "-", "*", "/", "%", "&", "|", "^", "~", "<<", ">>", "(", ")"):
                out_tokens.append(tok)
            elif re.fullmatch(r"\d+[fb]", tok):
                has_sym = True
                num = int(tok[:-1])
                direction = tok[-1]
                locs = num_labels.get(num, [])
                target = None
                if direction == "f":
                    for sidx, addr in locs:
                        if sidx > cur_idx:
                            target = addr
                            break
                else:
                    for sidx, addr in reversed(locs):
                        if sidx <= cur_idx:
                            target = addr
                            break
                if target is None:
                    if allow_unresolved:
                        out_tokens.append(str(cur_pc))
                        continue
                    raise KeyError(f"unresolved local label {tok} at {cur_pc:#x}")
                out_tokens.append(str(target))
            elif re.fullmatch(r"0x[0-9a-fA-F]+|0b[01]+|\d+", tok):
                out_tokens.append(str(int(tok, 0)))
            else:
                has_sym = True
                if tok in syms:
                    out_tokens.append(str(syms[tok]))
                elif allow_unresolved:
                    out_tokens.append("0")
                else:
                    raise KeyError(f"undefined symbol {tok!r} in {expr!r}")
        return self._safe_eval_int(" ".join(out_tokens)), has_sym

    def _parse_op(
        self,
        tok: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[tuple[int, int]]],
        cur_idx: int,
        allow_unresolved: bool,
    ) -> _Op:
        s = tok.strip()
        sl = s.lower()

        # Registers
        if sl in _REG8:
            return _Op("r8", reg=_REG8[sl], size=1)
        if sl in _REG16:
            return _Op("r16", reg=_REG16[sl], size=2)
        if sl in _SREG:
            return _Op("sreg", reg=_SREG[sl], size=2)
        # x87 stack register: st or st(0)..st(7)
        if sl == "st":
            return _Op("st", reg=0)
        stm = re.fullmatch(r"st\s*\(\s*([0-7])\s*\)", sl)
        if stm:
            return _Op("st", reg=int(stm.group(1)))

        # Optional size prefix: byte/word/dword/qword/tbyte [ptr]
        size = 0
        sz_m = re.match(r"^(byte|word|dword|qword|tbyte|far)\s+(?:ptr\s+)?(.*)$", s, re.IGNORECASE)
        is_far_mem = False
        if sz_m:
            kw = sz_m.group(1).lower()
            s = sz_m.group(2).strip()
            if kw == "far":
                is_far_mem = True
                size = 4
            else:
                size = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "tbyte": 10}[kw]

        # Optional segment override prefix: es:/cs:/ss:/ds:
        seg_prefix = None
        seg_m = re.match(r"^(es|cs|ss|ds)\s*:\s*(.*)$", s, re.IGNORECASE)
        if seg_m:
            seg_prefix = _SEG_PREFIX[seg_m.group(1).lower()]
            s = seg_m.group(2).strip()

        # Memory operand: `[...]`
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            # Optional segment override inside brackets: `[es:bx+4]`
            in_seg = re.match(r"^(es|cs|ss|ds)\s*:\s*(.*)$", inner, re.IGNORECASE)
            if in_seg:
                seg_prefix = _SEG_PREFIX[in_seg.group(1).lower()]
                inner = in_seg.group(2).strip()
            # Split additive terms preserving signs
            # Find base/index registers bx, bp, si, di
            parts = re.findall(r"[+-]?[^+-]+", inner.replace(" ", ""))
            regs: list[str] = []
            disp_parts: list[str] = []
            for p in parts:
                pl = p.lower()
                if pl in ("bx", "+bx", "bp", "+bp", "si", "+si", "di", "+di"):
                    regs.append(pl.lstrip("+"))
                else:
                    disp_parts.append(p)
            has_disp = bool(disp_parts)
            disp_val = 0
            disp_has_sym = False
            if has_disp:
                d_expr = "".join(disp_parts)
                if d_expr.startswith("+"):
                    d_expr = d_expr[1:]
                disp_val, disp_has_sym = self._eval_expr(
                    d_expr, syms, cur_pc, num_labels, cur_idx, allow_unresolved,
                )

            if not regs:
                # Direct [disp16]: mod=00, rm=110 (6)
                return _Op(
                    "mem", size=size, seg_prefix=seg_prefix,
                    mod=0, rm=6, disp=disp_val & 0xffff, disp_bytes=2, is_sym=disp_has_sym,
                )

            # Canonicalize register pair
            canon = tuple(sorted(regs, key=lambda r: ("bx", "bp", "si", "di").index(r)))
            if canon not in _RM16_BASES:
                raise ValueError(f"invalid 16-bit addressing mode: {tok!r}")
            rm = _RM16_BASES[canon]
            if not has_disp and rm != 6:
                mod, db = 0, 0
            elif not disp_has_sym and disp_val == 0 and rm != 6:
                mod, db = 0, 0
            elif not disp_has_sym and -128 <= disp_val <= 127:
                mod, db = 1, 1
            else:
                mod, db = 2, 2
            return _Op(
                "mem", size=size, seg_prefix=seg_prefix,
                mod=mod, rm=rm, disp=disp_val, disp_bytes=db, is_sym=disp_has_sym,
            )

        # Far immediate `seg:off` (e.g. `0x1000:0x0000` or `0x08:pm_entry`)
        if ":" in s and seg_prefix is None:
            seg_s, off_s = s.split(":", 1)
            sv, _ = self._eval_expr(seg_s, syms, cur_pc, num_labels, cur_idx, allow_unresolved)
            ov, osym = self._eval_expr(off_s, syms, cur_pc, num_labels, cur_idx, allow_unresolved)
            return _Op("far", val=ov & 0xffff, seg_val=sv & 0xffff, is_sym=osym)

        # Immediate / symbol (optional `offset sym` keyword)
        if s.lower().startswith("offset "):
            s = s[7:].strip()
        val, is_sym = self._eval_expr(s, syms, cur_pc, num_labels, cur_idx, allow_unresolved)
        return _Op("imm", size=size, val=val, is_sym=is_sym)

    @staticmethod
    def _encode_modrm(reg_field: int, rm_op: _Op) -> bytes:
        out = bytearray()
        if rm_op.kind in ("r8", "r16", "sreg"):
            out.append(0xc0 | ((reg_field & 7) << 3) | (rm_op.reg & 7))
        elif rm_op.kind == "mem":
            out.append(((rm_op.mod & 3) << 6) | ((reg_field & 7) << 3) | (rm_op.rm & 7))
            if rm_op.disp_bytes == 1:
                out.append(rm_op.disp & 0xff)
            elif rm_op.disp_bytes == 2:
                out.extend(struct.pack("<H", rm_op.disp & 0xffff))
        else:
            raise ValueError(f"expected reg or mem for ModRM, got {rm_op.kind}")
        return bytes(out)

    @staticmethod
    def _imm_bytes(val: int, size: int) -> bytes:
        if size == 1:
            return bytes([val & 0xff])
        if size == 2:
            return struct.pack("<H", val & 0xffff)
        raise ValueError(f"bad imm size {size}")

    def _encode_insn(
        self,
        prefixes: list[int],
        mnem: str,
        raw_ops: list[str],
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[tuple[int, int]]],
        cur_idx: int,
        br_wide: bool,
        allow_unresolved: bool,
    ) -> tuple[bytes, bool]:
        """Encode one 16-bit x86 instruction. Returns (bytes, needs_wide_branch)."""
        m = mnem.lower()
        pre = bytearray(prefixes)

        def parse_all() -> list[_Op]:
            return [
                self._parse_op(o, syms, cur_pc, num_labels, cur_idx, allow_unresolved)
                for o in raw_ops
            ]

        def with_seg(op: _Op) -> bytes:
            if op.seg_prefix is not None:
                return bytes(pre) + bytes([op.seg_prefix])
            return bytes(pre)

        # --- No-operand instructions ---
        if m in _NOARG_OPS and not raw_ops:
            return bytes(pre) + _NOARG_OPS[m], br_wide

        # --- AAM / AAD (default imm8 = 0x0a, or explicit imm8) ---
        if m in ("aam", "aad"):
            opb = 0xd4 if m == "aam" else 0xd5
            imm = 0x0a
            if raw_ops:
                ops = parse_all()
                imm = ops[0].val & 0xff
            return bytes(pre) + bytes([opb, imm]), br_wide

        # --- RET / RETN / RETF with optional imm16 ---
        if m in ("ret", "retn", "retf"):
            ops = parse_all()
            if not ops:
                return bytes(pre) + bytes([0xcb if m == "retf" else 0xc3]), br_wide
            if len(ops) == 1 and ops[0].kind == "imm":
                opb = 0xca if m == "retf" else 0xc2
                return bytes(pre) + bytes([opb]) + struct.pack("<H", ops[0].val & 0xffff), br_wide
            raise ValueError(f"bad operands for {m}: {raw_ops}")

        # --- INT imm8 ---
        if m == "int":
            ops = parse_all()
            if len(ops) != 1 or ops[0].kind != "imm":
                raise ValueError("int expects imm8")
            return bytes(pre) + bytes([0xcd, ops[0].val & 0xff]), br_wide

        # --- Conditional Jumps Jcc (relax short rel8 -> 8086-safe j!cc +3; jmp rel16) ---
        if m in _JCC:
            ops = parse_all()
            if len(ops) != 1 or ops[0].kind != "imm":
                raise ValueError(f"{m} expects target label")
            cc = _JCC[m]
            target = ops[0].val
            if not br_wide:
                rel = target - (cur_pc + len(pre) + 2)
                if allow_unresolved or (-128 <= rel <= 127):
                    return bytes(pre) + bytes([0x70 | cc, rel & 0xff]), False
            # Relaxed 5-byte form: j!cc +3 ; jmp near rel16
            rel16 = target - (cur_pc + len(pre) + 5)
            return bytes(pre) + bytes([0x70 | (cc ^ 1), 0x03, 0xe9]) + struct.pack("<H", rel16 & 0xffff), True

        # --- LOOP / LOOPE / LOOPNE / JCXZ (always short rel8) ---
        if m in ("loopne", "loopnz", "loope", "loopz", "loop", "jcxz"):
            ops = parse_all()
            opb = {
                "loopne": 0xe0, "loopnz": 0xe0,
                "loope": 0xe1, "loopz": 0xe1,
                "loop": 0xe2, "jcxz": 0xe3,
            }[m]
            rel = ops[0].val - (cur_pc + len(pre) + 2)
            if not allow_unresolved and not (-128 <= rel <= 127):
                raise ValueError(f"{m} target out of rel8 range: {rel}")
            return bytes(pre) + bytes([opb, rel & 0xff]), br_wide

        # --- JMP ---
        if m == "jmp":
            ops = parse_all()
            if len(ops) != 1:
                raise ValueError("jmp expects 1 operand")
            o = ops[0]
            if o.kind == "far":
                return bytes(pre) + bytes([0xea]) + struct.pack("<HH", o.val & 0xffff, o.seg_val & 0xffff), br_wide
            if o.kind == "imm":
                if not br_wide:
                    rel8 = o.val - (cur_pc + len(pre) + 2)
                    if allow_unresolved or (-128 <= rel8 <= 127):
                        return bytes(pre) + bytes([0xeb, rel8 & 0xff]), False
                rel16 = o.val - (cur_pc + len(pre) + 3)
                return bytes(pre) + bytes([0xe9]) + struct.pack("<H", rel16 & 0xffff), True
            if o.kind == "r16":
                return bytes(pre) + bytes([0xff]) + self._encode_modrm(4, o), br_wide
            if o.kind == "mem":
                ext = 5 if o.size == 4 else 4
                return with_seg(o) + bytes([0xff]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"unsupported jmp operand: {raw_ops}")

        # --- CALL ---
        if m == "call":
            ops = parse_all()
            if len(ops) != 1:
                raise ValueError("call expects 1 operand")
            o = ops[0]
            if o.kind == "far":
                return bytes(pre) + bytes([0x9a]) + struct.pack("<HH", o.val & 0xffff, o.seg_val & 0xffff), br_wide
            if o.kind == "imm":
                rel16 = o.val - (cur_pc + len(pre) + 3)
                return bytes(pre) + bytes([0xe8]) + struct.pack("<H", rel16 & 0xffff), br_wide
            if o.kind == "r16":
                return bytes(pre) + bytes([0xff]) + self._encode_modrm(2, o), br_wide
            if o.kind == "mem":
                ext = 3 if o.size == 4 else 2
                return with_seg(o) + bytes([0xff]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"unsupported call operand: {raw_ops}")

        # --- PUSH / POP ---
        if m == "push":
            ops = parse_all()
            o = ops[0]
            if o.kind == "r16":
                return bytes(pre) + bytes([0x50 + o.reg]), br_wide
            if o.kind == "sreg":
                return bytes(pre) + bytes([0x06 + (o.reg << 3)]), br_wide
            if o.kind == "mem":
                return with_seg(o) + bytes([0xff]) + self._encode_modrm(6, o), br_wide
            if o.kind == "imm":
                # 80186+ PUSH imm8 (0x6a) / imm16 (0x68)
                if o.size == 1 or (o.size == 0 and not o.is_sym and -128 <= o.val <= 127):
                    return bytes(pre) + bytes([0x6a, o.val & 0xff]), br_wide
                return bytes(pre) + bytes([0x68]) + struct.pack("<H", o.val & 0xffff), br_wide
            raise ValueError(f"bad push operand: {raw_ops}")

        if m == "pop":
            ops = parse_all()
            o = ops[0]
            if o.kind == "r16":
                return bytes(pre) + bytes([0x58 + o.reg]), br_wide
            if o.kind == "sreg":
                if o.reg == 1:
                    return bytes(pre) + bytes([0x0f]), br_wide  # undocumented 8086 POP CS
                return bytes(pre) + bytes([0x07 + (o.reg << 3)]), br_wide
            if o.kind == "mem":
                return with_seg(o) + bytes([0x8f]) + self._encode_modrm(0, o), br_wide
            raise ValueError(f"bad pop operand: {raw_ops}")

        # --- INC / DEC ---
        if m in ("inc", "dec"):
            ops = parse_all()
            o = ops[0]
            ext = 0 if m == "inc" else 1
            if o.kind == "r16":
                return bytes(pre) + bytes([(0x40 if m == "inc" else 0x48) + o.reg]), br_wide
            if o.kind == "r8":
                return bytes(pre) + bytes([0xfe]) + self._encode_modrm(ext, o), br_wide
            if o.kind == "mem":
                if o.size not in (1, 2):
                    raise ValueError(f"{m} [mem] requires byte/word ptr: {raw_ops}")
                opb = 0xfe if o.size == 1 else 0xff
                return with_seg(o) + bytes([opb]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"bad {m} operand: {raw_ops}")

        # --- MOV ---
        if m == "mov":
            ops = parse_all()
            if len(ops) != 2:
                raise ValueError("mov expects 2 operands")
            dst, src = ops
            # Segment register moves
            if dst.kind == "sreg" and src.kind in ("r16", "mem"):
                return with_seg(src) + bytes([0x8e]) + self._encode_modrm(dst.reg, src), br_wide
            if src.kind == "sreg" and dst.kind in ("r16", "mem"):
                return with_seg(dst) + bytes([0x8c]) + self._encode_modrm(src.reg, dst), br_wide
            # Reg <- Imm
            if dst.kind == "r8" and src.kind == "imm":
                return bytes(pre) + bytes([0xb0 + dst.reg, src.val & 0xff]), br_wide
            if dst.kind == "r16" and src.kind == "imm":
                return bytes(pre) + bytes([0xb8 + dst.reg]) + struct.pack("<H", src.val & 0xffff), br_wide
            # Mem <- Imm
            if dst.kind == "mem" and src.kind == "imm":
                sz = dst.size
                if sz not in (1, 2):
                    raise ValueError(f"mov [mem], imm requires byte/word ptr: {raw_ops}")
                opb = 0xc6 if sz == 1 else 0xc7
                return with_seg(dst) + bytes([opb]) + self._encode_modrm(0, dst) + self._imm_bytes(src.val, sz), br_wide
            # Short moffs16 forms: mov al/ax, [disp16] & mov [disp16], al/ax
            if dst.kind == "r8" and dst.reg == 0 and src.kind == "mem" and src.mod == 0 and src.rm == 6:
                return with_seg(src) + bytes([0xa0]) + struct.pack("<H", src.disp & 0xffff), br_wide
            if dst.kind == "r16" and dst.reg == 0 and src.kind == "mem" and src.mod == 0 and src.rm == 6:
                return with_seg(src) + bytes([0xa1]) + struct.pack("<H", src.disp & 0xffff), br_wide
            if src.kind == "r8" and src.reg == 0 and dst.kind == "mem" and dst.mod == 0 and dst.rm == 6:
                return with_seg(dst) + bytes([0xa2]) + struct.pack("<H", dst.disp & 0xffff), br_wide
            if src.kind == "r16" and src.reg == 0 and dst.kind == "mem" and dst.mod == 0 and dst.rm == 6:
                return with_seg(dst) + bytes([0xa3]) + struct.pack("<H", dst.disp & 0xffff), br_wide
            # Reg <- Reg (use 0x88/0x89 matching GNU as)
            if dst.kind == "r8" and src.kind == "r8":
                return bytes(pre) + bytes([0x88]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "r16" and src.kind == "r16":
                return bytes(pre) + bytes([0x89]) + self._encode_modrm(src.reg, dst), br_wide
            # Reg <- Mem
            if dst.kind == "r8" and src.kind == "mem":
                return with_seg(src) + bytes([0x8a]) + self._encode_modrm(dst.reg, src), br_wide
            if dst.kind == "r16" and src.kind == "mem":
                return with_seg(src) + bytes([0x8b]) + self._encode_modrm(dst.reg, src), br_wide
            # Mem <- Reg
            if dst.kind == "mem" and src.kind == "r8":
                return with_seg(dst) + bytes([0x88]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "mem" and src.kind == "r16":
                return with_seg(dst) + bytes([0x89]) + self._encode_modrm(src.reg, dst), br_wide
            raise ValueError(f"bad mov operands: {raw_ops}")

        # --- XCHG ---
        if m == "xchg":
            ops = parse_all()
            a, b = ops
            if a.kind == "r16" and b.kind == "r16":
                if a.reg == 0:
                    return bytes(pre) + bytes([0x90 + b.reg]), br_wide
                if b.reg == 0:
                    return bytes(pre) + bytes([0x90 + a.reg]), br_wide
                return bytes(pre) + bytes([0x87]) + self._encode_modrm(b.reg, a), br_wide
            if a.kind == "r8" and b.kind == "r8":
                return bytes(pre) + bytes([0x86]) + self._encode_modrm(b.reg, a), br_wide
            if a.kind == "r8" and b.kind == "mem":
                return with_seg(b) + bytes([0x86]) + self._encode_modrm(a.reg, b), br_wide
            if a.kind == "mem" and b.kind == "r8":
                return with_seg(a) + bytes([0x86]) + self._encode_modrm(b.reg, a), br_wide
            if a.kind == "r16" and b.kind == "mem":
                return with_seg(b) + bytes([0x87]) + self._encode_modrm(a.reg, b), br_wide
            if a.kind == "mem" and b.kind == "r16":
                return with_seg(a) + bytes([0x87]) + self._encode_modrm(b.reg, a), br_wide
            raise ValueError(f"bad xchg operands: {raw_ops}")

        # --- LEA / LDS / LES / BOUND ---
        if m in ("lea", "lds", "les", "bound"):
            ops = parse_all()
            dst, src = ops
            if dst.kind != "r16" or src.kind != "mem":
                raise ValueError(f"{m} expects r16, [mem]")
            opb = {"lea": 0x8d, "lds": 0xc5, "les": 0xc4, "bound": 0x62}[m]
            return with_seg(src) + bytes([opb]) + self._encode_modrm(dst.reg, src), br_wide

        # --- IN / OUT ---
        if m == "in":
            ops = parse_all()
            dst, src = ops
            w = 1 if dst.kind == "r16" else 0
            if dst.reg != 0:
                raise ValueError("in destination must be al or ax")
            if src.kind == "imm":
                return bytes(pre) + bytes([0xe4 | w, src.val & 0xff]), br_wide
            if src.kind == "r16" and src.reg == 2:  # dx
                return bytes(pre) + bytes([0xec | w]), br_wide
            raise ValueError(f"bad in operands: {raw_ops}")

        if m == "out":
            ops = parse_all()
            dst, src = ops
            w = 1 if src.kind == "r16" else 0
            if src.reg != 0:
                raise ValueError("out source must be al or ax")
            if dst.kind == "imm":
                return bytes(pre) + bytes([0xe6 | w, dst.val & 0xff]), br_wide
            if dst.kind == "r16" and dst.reg == 2:  # dx
                return bytes(pre) + bytes([0xee | w]), br_wide
            raise ValueError(f"bad out operands: {raw_ops}")

        # --- Group 1 ALU: ADD, OR, ADC, SBB, AND, SUB, XOR, CMP ---
        if m in _ALU_OPS:
            ops = parse_all()
            dst, src = ops
            base_op, ext = _ALU_OPS[m]
            if dst.kind == "r8" and src.kind == "r8":
                return bytes(pre) + bytes([base_op | 0x00]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "r16" and src.kind == "r16":
                return bytes(pre) + bytes([base_op | 0x01]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "r8" and src.kind == "mem":
                return with_seg(src) + bytes([base_op | 0x02]) + self._encode_modrm(dst.reg, src), br_wide
            if dst.kind == "r16" and src.kind == "mem":
                return with_seg(src) + bytes([base_op | 0x03]) + self._encode_modrm(dst.reg, src), br_wide
            if dst.kind == "mem" and src.kind == "r8":
                return with_seg(dst) + bytes([base_op | 0x00]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "mem" and src.kind == "r16":
                return with_seg(dst) + bytes([base_op | 0x01]) + self._encode_modrm(src.reg, dst), br_wide
            if src.kind == "imm":
                sz = dst.size if dst.kind == "mem" else (1 if dst.kind == "r8" else 2)
                if sz not in (1, 2):
                    raise ValueError(f"{m} [mem], imm requires byte/word ptr: {raw_ops}")
                if sz == 1:
                    if dst.kind == "r8" and dst.reg == 0:
                        return bytes(pre) + bytes([base_op | 0x04, src.val & 0xff]), br_wide
                    return with_seg(dst) + bytes([0x80]) + self._encode_modrm(ext, dst) + bytes([src.val & 0xff]), br_wide
                # 16-bit immediate: use sign-extended 0x83 when -128..127 and non-symbol (except AL/AX short form)
                if not src.is_sym and -128 <= src.val <= 127 and not (dst.kind == "r16" and dst.reg == 0 and False):
                    return with_seg(dst) + bytes([0x83]) + self._encode_modrm(ext, dst) + bytes([src.val & 0xff]), br_wide
                if dst.kind == "r16" and dst.reg == 0:
                    return bytes(pre) + bytes([base_op | 0x05]) + struct.pack("<H", src.val & 0xffff), br_wide
                return with_seg(dst) + bytes([0x81]) + self._encode_modrm(ext, dst) + struct.pack("<H", src.val & 0xffff), br_wide
            raise ValueError(f"bad {m} operands: {raw_ops}")

        # --- TEST ---
        if m == "test":
            ops = parse_all()
            dst, src = ops
            if dst.kind == "r8" and src.kind == "r8":
                return bytes(pre) + bytes([0x84]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "r16" and src.kind == "r16":
                return bytes(pre) + bytes([0x85]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "mem" and src.kind == "r8":
                return with_seg(dst) + bytes([0x84]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "mem" and src.kind == "r16":
                return with_seg(dst) + bytes([0x85]) + self._encode_modrm(src.reg, dst), br_wide
            if dst.kind == "r8" and src.kind == "mem":
                return with_seg(src) + bytes([0x84]) + self._encode_modrm(dst.reg, src), br_wide
            if dst.kind == "r16" and src.kind == "mem":
                return with_seg(src) + bytes([0x85]) + self._encode_modrm(dst.reg, src), br_wide
            if src.kind == "imm":
                sz = dst.size if dst.kind == "mem" else (1 if dst.kind == "r8" else 2)
                if sz == 1:
                    if dst.kind == "r8" and dst.reg == 0:
                        return bytes(pre) + bytes([0xa8, src.val & 0xff]), br_wide
                    return with_seg(dst) + bytes([0xf6]) + self._encode_modrm(0, dst) + bytes([src.val & 0xff]), br_wide
                if sz == 2:
                    if dst.kind == "r16" and dst.reg == 0:
                        return bytes(pre) + bytes([0xa9]) + struct.pack("<H", src.val & 0xffff), br_wide
                    return with_seg(dst) + bytes([0xf7]) + self._encode_modrm(0, dst) + struct.pack("<H", src.val & 0xffff), br_wide
            raise ValueError(f"bad test operands: {raw_ops}")

        # --- Group 2 Shifts & Rotates ---
        if m in _SHIFT_OPS:
            ops = parse_all()
            dst, cnt = ops
            ext = _SHIFT_OPS[m]
            sz = dst.size if dst.kind == "mem" else (1 if dst.kind == "r8" else 2)
            if sz not in (1, 2):
                raise ValueError(f"{m} [mem] requires byte/word ptr: {raw_ops}")
            w = 0 if sz == 1 else 1
            if cnt.kind == "r8" and cnt.reg == 1:  # cl
                return with_seg(dst) + bytes([0xd2 | w]) + self._encode_modrm(ext, dst), br_wide
            if cnt.kind == "imm":
                if cnt.val == 1:
                    return with_seg(dst) + bytes([0xd0 | w]) + self._encode_modrm(ext, dst), br_wide
                # 80186+ shift by imm8 (0xc0 / 0xc1)
                return with_seg(dst) + bytes([0xc0 | w]) + self._encode_modrm(ext, dst) + bytes([cnt.val & 0xff]), br_wide
            raise ValueError(f"bad {m} operands: {raw_ops}")

        # --- Group 3: NOT, NEG, MUL, IMUL (1-op, 2-op/3-op 186+), DIV, IDIV ---
        if m in _GRP3_OPS:
            ops = parse_all()
            if m == "imul" and len(ops) in (2, 3):
                # 80186+ IMUL r16, r/m16, imm8/imm16 (or 2-op IMUL r16, imm)
                if len(ops) == 2:
                    dst, imm = ops[0], ops[1]
                    src = dst
                else:
                    dst, src, imm = ops[0], ops[1], ops[2]
                if dst.kind != "r16" or src.kind not in ("r16", "mem") or imm.kind != "imm":
                    raise ValueError(f"bad imul operands: {raw_ops}")
                if not imm.is_sym and -128 <= imm.val <= 127:
                    return with_seg(src) + bytes([0x6b]) + self._encode_modrm(dst.reg, src) + bytes([imm.val & 0xff]), br_wide
                return with_seg(src) + bytes([0x69]) + self._encode_modrm(dst.reg, src) + struct.pack("<H", imm.val & 0xffff), br_wide
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            o = ops[0]
            ext = _GRP3_OPS[m]
            sz = o.size if o.kind == "mem" else (1 if o.kind == "r8" else 2)
            if sz not in (1, 2):
                raise ValueError(f"{m} [mem] requires byte/word ptr: {raw_ops}")
            opb = 0xf6 if sz == 1 else 0xf7
            return with_seg(o) + bytes([opb]) + self._encode_modrm(ext, o), br_wide

        # --- 80186 ENTER imm16, imm8 ---
        if m == "enter":
            ops = parse_all()
            if len(ops) != 2 or ops[0].kind != "imm" or ops[1].kind != "imm":
                raise ValueError("enter expects imm16, imm8")
            return bytes(pre) + bytes([0xc8]) + struct.pack("<HB", ops[0].val & 0xffff, ops[1].val & 0xff), br_wide

        # --- 80286 Protected Mode / System Instructions ---
        if m in ("sldt", "str", "lldt", "ltr", "verr", "verw"):
            ops = parse_all()
            ext = {"sldt": 0, "str": 1, "lldt": 2, "ltr": 3, "verr": 4, "verw": 5}[m]
            o = ops[0]
            return with_seg(o) + bytes([0x0f, 0x00]) + self._encode_modrm(ext, o), br_wide

        if m in ("sgdt", "sidt", "lgdt", "lidt", "smsw", "lmsw"):
            ops = parse_all()
            ext = {"sgdt": 0, "sidt": 1, "lgdt": 2, "lidt": 3, "smsw": 4, "lmsw": 6}[m]
            o = ops[0]
            return with_seg(o) + bytes([0x0f, 0x01]) + self._encode_modrm(ext, o), br_wide

        if m in ("lar", "lsl"):
            ops = parse_all()
            dst, src = ops
            if dst.kind != "r16" or src.kind not in ("r16", "mem"):
                raise ValueError(f"{m} expects r16, r/m16")
            op2 = 0x02 if m == "lar" else 0x03
            return with_seg(src) + bytes([0x0f, op2]) + self._encode_modrm(dst.reg, src), br_wide

        if m == "arpl":
            ops = parse_all()
            dst, src = ops
            if dst.kind not in ("r16", "mem") or src.kind != "r16":
                raise ValueError("arpl expects r/m16, r16")
            return with_seg(dst) + bytes([0x63]) + self._encode_modrm(src.reg, dst), br_wide

        # --- NEC V20/V30 Bit / Nibble Instructions ---
        if m in ("rol4", "ror4"):
            ops = parse_all()
            op2 = 0x28 if m == "rol4" else 0x2a
            o = ops[0]
            return with_seg(o) + bytes([0x0f, op2]) + self._encode_modrm(0, o), br_wide

        # --- 8087 / 80287 x87 FPU Instructions ---
        if m in ("fnstcw", "fstcw", "fldcw", "fnstsw", "fstsw",
                 "fnstenv", "fstenv", "fldenv", "fnsave", "fsave", "frstor"):
            ops = parse_all()
            o = ops[0]
            need_wait = not m.startswith("fn") and m not in ("fldcw", "fldenv", "frstor")
            wp = b"\x9b" if need_wait else b""
            if m in ("fnstsw", "fstsw") and o.kind == "r16" and o.reg == 0:
                return bytes(pre) + wp + bytes([0xdf, 0xe0]), br_wide
            tbl = {
                "fldcw": (0xd9, 5), "fnstcw": (0xd9, 7), "fstcw": (0xd9, 7),
                "fnstsw": (0xdd, 7), "fstsw": (0xdd, 7),
                "fldenv": (0xd9, 4), "fnstenv": (0xd9, 6), "fstenv": (0xd9, 6),
                "frstor": (0xdd, 4), "fnsave": (0xdd, 6), "fsave": (0xdd, 6),
            }
            opb, ext = tbl[m]
            return with_seg(o) + wp + bytes([opb]) + self._encode_modrm(ext, o), br_wide

        if m in ("fbld", "fbstp"):
            ops = parse_all()
            o = ops[0]
            if o.kind != "mem":
                raise ValueError(f"{m} expects memory operand")
            ext = 4 if m == "fbld" else 6
            return with_seg(o) + bytes([0xdf]) + self._encode_modrm(ext, o), br_wide

        if m == "ffree":
            ops = parse_all()
            o = ops[0]
            if o.kind != "st":
                raise ValueError(f"ffree expects st(i): {raw_ops}")
            return bytes(pre) + bytes([0xdd, 0xc0 + o.reg]), br_wide

        if m in ("fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"):
            ops = parse_all()
            o = ops[0]
            if o.kind != "mem" or o.size not in (2, 4):
                raise ValueError(f"{m} expects word/dword ptr [mem]: {raw_ops}")
            ext = {
                "fiadd": 0, "fimul": 1, "ficom": 2, "ficomp": 3,
                "fisub": 4, "fisubr": 5, "fidiv": 6, "fidivr": 7,
            }[m]
            opb = 0xde if o.size == 2 else 0xda
            return with_seg(o) + bytes([opb]) + self._encode_modrm(ext, o), br_wide

        if m in ("fld", "fst", "fstp"):
            ops = parse_all()
            o = ops[0]
            if o.kind == "st":
                b2 = {"fld": 0xc0, "fst": 0xd0, "fstp": 0xd8}[m]
                opb = 0xd9 if m == "fld" else 0xdd
                return bytes(pre) + bytes([opb, b2 + o.reg]), br_wide
            if o.kind == "mem":
                if o.size == 4:
                    ext = {"fld": 0, "fst": 2, "fstp": 3}[m]
                    return with_seg(o) + bytes([0xd9]) + self._encode_modrm(ext, o), br_wide
                if o.size == 8:
                    ext = {"fld": 0, "fst": 2, "fstp": 3}[m]
                    return with_seg(o) + bytes([0xdd]) + self._encode_modrm(ext, o), br_wide
                if o.size == 10 and m in ("fld", "fstp"):
                    ext = 5 if m == "fld" else 7
                    return with_seg(o) + bytes([0xdb]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"bad {m} operand: {raw_ops}")

        if m in ("fild", "fist", "fistp"):
            ops = parse_all()
            o = ops[0]
            if o.kind != "mem":
                raise ValueError(f"{m} expects memory operand")
            if o.size == 2:
                ext = {"fild": 0, "fist": 2, "fistp": 3}[m]
                return with_seg(o) + bytes([0xdf]) + self._encode_modrm(ext, o), br_wide
            if o.size == 4:
                ext = {"fild": 0, "fist": 2, "fistp": 3}[m]
                return with_seg(o) + bytes([0xdb]) + self._encode_modrm(ext, o), br_wide
            if o.size == 8 and m in ("fild", "fistp"):
                ext = 5 if m == "fild" else 7
                return with_seg(o) + bytes([0xdf]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"bad {m} size {o.size}: {raw_ops}")

        if m == "fxch":
            ops = parse_all()
            idx = ops[0].reg if ops else 1
            return bytes(pre) + bytes([0xd9, 0xc8 + idx]), br_wide

        if m in ("fcom", "fcomp"):
            ops = parse_all()
            ext = 2 if m == "fcom" else 3
            if not ops:
                return bytes(pre) + bytes([0xd8, 0xd1 if m == "fcom" else 0xd9]), br_wide
            o = ops[0]
            if o.kind == "st":
                return bytes(pre) + bytes([0xd8, (0xd0 if m == "fcom" else 0xd8) + o.reg]), br_wide
            if o.kind == "mem":
                opb = 0xd8 if o.size == 4 else 0xdc
                return with_seg(o) + bytes([opb]) + self._encode_modrm(ext, o), br_wide
            raise ValueError(f"bad {m} operand: {raw_ops}")

        if m in ("fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr",
                 "faddp", "fsubp", "fsubrp", "fmulp", "fdivp", "fdivrp"):
            ops = parse_all()
            # Memory operand (m32 / m64)
            if len(ops) == 1 and ops[0].kind == "mem":
                ext = {"fadd": 0, "fmul": 1, "fsub": 4, "fsubr": 5, "fdiv": 6, "fdivr": 7}[m]
                opb = 0xd8 if ops[0].size == 4 else 0xdc
                return with_seg(ops[0]) + bytes([opb]) + self._encode_modrm(ext, ops[0]), br_wide
            # Popping forms: default st(1), st(0)
            if m.endswith("p"):
                idx = 1
                if len(ops) == 2 and ops[0].kind == "st" and ops[1].kind == "st" and ops[1].reg == 0:
                    idx = ops[0].reg
                elif len(ops) == 1 and ops[0].kind == "st":
                    idx = ops[0].reg
                base_b = {
                    "faddp": 0xc0, "fmulp": 0xc8,
                    "fsubrp": 0xe0, "fsubp": 0xe8,
                    "fdivrp": 0xf0, "fdivp": 0xf8,
                }[m]
                return bytes(pre) + bytes([0xde, base_b + idx]), br_wide
            # Register-to-register: st(0), st(i) -> D8; st(i), st(0) -> DC
            if len(ops) == 2 and ops[0].kind == "st" and ops[1].kind == "st":
                if ops[0].reg == 0:
                    base_b = {
                        "fadd": 0xc0, "fmul": 0xc8,
                        "fsub": 0xe0, "fsubr": 0xe8,
                        "fdiv": 0xf0, "fdivr": 0xf8,
                    }[m]
                    return bytes(pre) + bytes([0xd8, base_b + ops[1].reg]), br_wide
                if ops[1].reg == 0:
                    base_b = {
                        "fadd": 0xc0, "fmul": 0xc8,
                        "fsubr": 0xe0, "fsub": 0xe8,
                        "fdivr": 0xf0, "fdiv": 0xf8,
                    }[m]
                    return bytes(pre) + bytes([0xdc, base_b + ops[0].reg]), br_wide
            raise ValueError(f"bad x87 arithmetic operands: {m} {raw_ops}")

        raise ValueError(f"unknown 16-bit x86 instruction: {mnem!r} ops={raw_ops!r}")

    def assemble(self) -> X86Image:
        sections: dict[str, list[tuple[str, Any]]] = {
            ".text": [],
            ".rodata": [],
            ".data": [],
            ".bss": [],
        }
        cur_sec = ".text"
        equs: dict[str, str] = {}

        for src in self._sources:
            cleaned = _remove_block_comments(src)
            for raw_line in cleaned.splitlines():
                stripped = _strip_comments(raw_line).strip()
                if not stripped:
                    continue
                for line in _split_top(stripped, ";"):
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
                        elif d in (".globl", ".global", ".code16", ".intel_syntax", ".type", ".size"):
                            pass
                        elif d in (".equ", ".set"):
                            k, v = arg.split(",", 1)
                            equs[k.strip()] = v.strip()
                        elif d in (".align", ".p2align", ".balign", ".org",
                                   ".byte", ".short", ".hword", ".word",
                                   ".long", ".4byte", ".quad", ".8byte",
                                   ".ascii", ".asciz", ".string",
                                   ".space", ".zero"):
                            sections[cur_sec].append(("dir", (d, arg)))
                        else:
                            raise SyntaxError(f"unsupported directive {d!r} in {raw_line!r}")
                    else:
                        # Peel optional instruction prefixes (rep, repe, repne, lock, es/cs/ss/ds)
                        prefixes: list[int] = []
                        rest = line
                        while True:
                            p = rest.split(None, 1)
                            if len(p) == 2 and p[0].lower() in _PREFIXES:
                                prefixes.append(_PREFIXES[p[0].lower()])
                                rest = p[1].strip()
                            else:
                                break
                        parts = rest.split(None, 1)
                        mnem = parts[0]
                        ops = _split_top(parts[1], ",") if len(parts) > 1 else []
                        sections[cur_sec].append(("insn", (prefixes, mnem, ops, line)))

        code_stmts = sections[".text"]
        data_stmts = sections[".rodata"] + sections[".data"]
        bss_stmts = sections[".bss"]

        br_wide: dict[int, bool] = {
            idx: False for idx, (k, _) in enumerate(code_stmts) if k == "insn"
        }

        syms: dict[str, int] = {"_code_start": 0, "_data_start": 0}
        sym_seg: dict[str, str] = {"_code_start": "code", "_data_start": "data"}
        num_labels_code: dict[int, list[tuple[int, int]]] = {}
        num_labels_data: dict[int, list[tuple[int, int]]] = {}

        def eval_equs() -> None:
            for _ in range(4):
                for k, v in equs.items():
                    try:
                        val, _ = self._eval_expr(v, syms, 0, num_labels_code, -1, False)
                        syms[k] = val
                    except KeyError:
                        pass

        def emit_dir(
            buf: bytearray,
            d: str,
            arg: str,
            cur_syms: dict[str, int],
            nl: dict[int, list[tuple[int, int]]],
            idx: int,
            allow_unres: bool,
        ) -> None:
            pc = len(buf)
            if d in (".align", ".p2align"):
                al = 1 << int(arg.split(",")[0].strip(), 0)
                buf.extend(b"\x00" * ((-pc) & (al - 1)))
            elif d == ".balign":
                al = int(arg.split(",")[0].strip(), 0)
                buf.extend(b"\x00" * ((-pc) & (al - 1)))
            elif d == ".org":
                target, _ = self._eval_expr(arg, cur_syms, pc, nl, idx, allow_unres)
                if target < pc:
                    raise ValueError(f".org {target:#x} < pc {pc:#x}")
                buf.extend(b"\x00" * (target - pc))
            elif d == ".byte":
                for item in _split_top(arg, ","):
                    v, _ = self._eval_expr(item, cur_syms, pc, nl, idx, allow_unres)
                    buf.append(v & 0xff)
            elif d in (".short", ".hword", ".word"):
                for item in _split_top(arg, ","):
                    v, _ = self._eval_expr(item, cur_syms, pc, nl, idx, allow_unres)
                    buf.extend(struct.pack("<H", v & 0xffff))
            elif d in (".long", ".4byte"):
                for item in _split_top(arg, ","):
                    v, _ = self._eval_expr(item, cur_syms, pc, nl, idx, allow_unres)
                    buf.extend(struct.pack("<I", v & 0xffffffff))
            elif d in (".quad", ".8byte"):
                for item in _split_top(arg, ","):
                    v, _ = self._eval_expr(item, cur_syms, pc, nl, idx, allow_unres)
                    buf.extend(struct.pack("<Q", v & 0xffffffffffffffff))
            elif d == ".ascii":
                buf.extend(_parse_c_string(arg))
            elif d in (".asciz", ".string"):
                buf.extend(_parse_c_string(arg) + b"\x00")
            elif d in (".space", ".zero"):
                parts = _split_top(arg, ",")
                nbytes, _ = self._eval_expr(parts[0], cur_syms, pc, nl, idx, allow_unres)
                fill = 0
                if len(parts) > 1:
                    fill, _ = self._eval_expr(parts[1], cur_syms, pc, nl, idx, allow_unres)
                buf.extend(bytes([fill & 0xff]) * nbytes)

        final_code = bytearray()
        final_data = bytearray()
        final_listing: list[str] = []
        bss_size = 0

        for pass_num in range(10):
            allow_unres = pass_num == 0
            eval_equs()
            new_syms = dict(syms)
            new_syms["_code_start"] = 0
            new_syms["_data_start"] = 0
            new_nl_code: dict[int, list[tuple[int, int]]] = {}
            new_nl_data: dict[int, list[tuple[int, int]]] = {}
            code = bytearray()
            data = bytearray()
            listing: list[str] = []
            changed = False

            # 1. Code segment (.text)
            for idx, (kind, payload) in enumerate(code_stmts):
                pc = len(code)
                if kind == "label":
                    if payload.isdigit():
                        new_nl_code.setdefault(int(payload), []).append((idx, pc))
                    else:
                        if new_syms.get(payload) != pc:
                            changed = True
                        new_syms[payload] = pc
                        sym_seg[payload] = "code"
                elif kind == "dir":
                    emit_dir(code, payload[0], payload[1], syms, num_labels_code, idx, allow_unres)
                elif kind == "insn":
                    prefixes, mnem, ops, raw_txt = payload
                    prev_w = br_wide[idx]
                    enc, next_w = self._encode_insn(
                        prefixes, mnem, ops, syms, pc, num_labels_code, idx, prev_w, allow_unres,
                    )
                    if next_w and not prev_w:
                        br_wide[idx] = True
                        changed = True
                    listing.append(f"{pc:04x}: {enc.hex():<16s} {raw_txt}")
                    code.extend(enc)

            if new_syms.get("_code_end") != len(code):
                changed = True
            new_syms["_code_end"] = len(code)
            sym_seg["_code_end"] = "code"

            # 2. Data segment (.rodata + .data)
            for idx, (kind, payload) in enumerate(data_stmts):
                pc = len(data)
                if kind == "label":
                    if payload.isdigit():
                        new_nl_data.setdefault(int(payload), []).append((idx, pc))
                    else:
                        if new_syms.get(payload) != pc:
                            changed = True
                        new_syms[payload] = pc
                        sym_seg[payload] = "data"
                elif kind == "dir":
                    emit_dir(data, payload[0], payload[1], syms, num_labels_data, idx, allow_unres)

            while len(data) % 2 != 0:
                data.append(0)
            if new_syms.get("_bss_start") != len(data):
                changed = True
            new_syms["_bss_start"] = len(data)
            sym_seg["_bss_start"] = "data"

            # 3. BSS in Data segment
            b_pc = len(data)
            for idx, (kind, payload) in enumerate(bss_stmts):
                if kind == "label":
                    if new_syms.get(payload) != b_pc:
                        changed = True
                    new_syms[payload] = b_pc
                    sym_seg[payload] = "data"
                elif kind == "dir":
                    d, arg = payload
                    if d in (".align", ".p2align"):
                        al = 1 << int(arg.split(",")[0].strip(), 0)
                        b_pc = (b_pc + al - 1) & ~(al - 1)
                    elif d == ".balign":
                        al = int(arg.split(",")[0].strip(), 0)
                        b_pc = (b_pc + al - 1) & ~(al - 1)
                    elif d in (".space", ".zero"):
                        parts = _split_top(arg, ",")
                        nbytes, _ = self._eval_expr(parts[0], syms, b_pc, num_labels_data, idx, allow_unres)
                        b_pc += nbytes
            b_pc = (b_pc + 15) & ~15
            if new_syms.get("_bss_end") != b_pc:
                changed = True
            new_syms["_bss_end"] = b_pc
            sym_seg["_bss_end"] = "data"

            syms = new_syms
            num_labels_code = new_nl_code
            num_labels_data = new_nl_data
            eval_equs()
            final_code = code
            final_data = data
            final_listing = listing
            bss_size = b_pc - len(data)

            if not changed and pass_num >= 1:
                break
        else:
            raise RuntimeError("x86_16 assembler branch relaxation did not converge")

        if len(final_code) > 65536:
            raise ValueError(f"x86_16 code segment exceeds 64 KiB: {len(final_code)} bytes")
        if len(final_data) + bss_size > 65536:
            raise ValueError(f"x86_16 data+bss segment exceeds 64 KiB: {len(final_data) + bss_size} bytes")

        return X86Image(
            code=final_code,
            data=final_data,
            bss_size=bss_size,
            symbols=syms,
            sym_seg=sym_seg,
            listing=final_listing,
        )
