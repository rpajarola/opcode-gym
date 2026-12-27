"""
Self-contained NS32000 (NS32016 / NS32032 / NS32332 / NS32532 + NS32081 / NS32381)
assembler for opcode-gym (MIT License).

Encodings verified directly against:
  - National Semiconductor Series 32000 Instruction Set Reference Manual (2017 ed.)
  - National Semiconductor 1988 Series 32000 Microprocessors Databook

Key NS32000 binary encoding rules:
  - Basic instructions (1, 2, or 3 bytes) and data in memory are LITTLE-ENDIAN.
  - Displacement extensions (1, 2, or 4 bytes) and Immediate operands (1/2/4/8B)
    are BIG-ENDIAN.
  - Extension byte emission order:
      1. Basic instruction bytes (LE)
      2. Scaled-index byte for operand A (if any), then operand B (if any)
      3. Addressing extension(s) for operand A, then operand B
      4. Implied operand extension(s) (imm / disp) in syntax order
  - Variable-length displacement relaxation is monotonic (1 -> 2 -> 4 bytes),
    converging to minimal instruction sizes in <= 4 passes.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import re
import struct
from typing import Any


@dataclass
class Image:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    relocs32: list[int]
    listing: list[str]


# Operand length encodings: i field (2 bits) and f field (1 bit)
_I_CODE = {"b": 0, "w": 1, "d": 3}
_I_BYTES = {"b": 1, "w": 2, "d": 4}
_F_CODE = {"f": 1, "l": 0}
_F_BYTES = {"f": 4, "l": 8}

# Condition codes for Bcond and Scondi (4-bit short field)
_COND_CODES = {
    "eq": 0, "ne": 1, "cs": 2, "cc": 3,
    "hi": 4, "ls": 5, "gt": 6, "le": 7,
    "fs": 8, "fc": 9, "lo": 10, "hs": 11,
    "lt": 12, "ge": 13,
}

# Dedicated processor registers for LPRi / SPRi (4-bit short field)
_PROCREGS = {
    "upsr": 0, "dcr": 1, "bpc": 2, "dsr": 3, "car": 4,
    "fp": 8, "sp": 9, "sb": 10, "usp": 11,
    "cfg": 12, "psr": 13, "intbase": 14, "mod": 15,
}

# MMU registers for LMR / SMR (4-bit short field)
_MMUREGS = {
    "bpr0": 0, "bpr1": 1, "pf0": 4, "pf1": 5,
    "sc": 8, "msr": 10, "bcnt": 11,
    "ptb0": 12, "ptb1": 13, "eia": 15,
}

# Scaled index mode codes
_SCALE_MODES = {"b": 0x1c, "w": 0x1d, "d": 0x1e, "q": 0x1f}

# Format 4: 2-byte basic instruction (gen1:23? no: 16-bit: gen1[15:11], gen2[10:6], op[5:2], i[1:0])
_FMT4_OPS = {
    "add":  0x00,  # 0000 i
    "cmp":  0x04,  # 0001 i
    "bic":  0x08,  # 0010 i
    "addc": 0x10,  # 0100 i
    "mov":  0x14,  # 0101 i
    "or":   0x18,  # 0110 i
    "sub":  0x20,  # 1000 i
    "and":  0x28,  # 1010 i
    "subc": 0x30,  # 1100 i
    "tbit": 0x34,  # 1101 i
    "xor":  0x38,  # 1110 i
}

# Format 2: 2-byte basic instruction (gen[15:11], short/quick[10:7], op[6:2], i[1:0])
_FMT2_QUICK = {
    "addq": 0x0c,  # 00011 i
    "cmpq": 0x1c,  # 00111 i
    "acb":  0x4c,  # 10011 i (+ disp)
    "movq": 0x5c,  # 10111 i
}

# Format 3: 2-byte basic instruction (gen[15:11], op[10:2], i[1:0])
_FMT3_I = {
    "adjsp": 0x57c,  # 101011111 i  (bits 10..0: 101011111 ii)
    "case":  0x77c,  # 111011111 i  (bits 10..0: 111011111 ii)
}
_FMT3_FIXED = {
    "cxpd":    0x07f,  # 00001111111
    "bicpsrb": 0x17c,  # 00101111100
    "bicpsrw": 0x17d,  # 00101111101
    "jump":    0x27f,  # 01001111111
    "bispsrb": 0x37c,  # 01101111100
    "bispsrw": 0x37d,  # 01101111101
    "jsr":     0x67f,  # 11001111111
}

# Format 6: 3-byte basic instruction (byte0 = 0x4e, gen1[23:19], gen2[18:14], op[13:10], i[9:8])
_FMT6_OPS = {
    "rot":   0x0,  # count(read.B), dest(rmw.i)
    "ash":   0x1,  # count(read.B), dest(rmw.i)
    "cbit":  0x2,  # offset(read.i), base(regaddr)
    "cbiti": 0x3,
    "lsh":   0x5,  # count(read.B), dest(rmw.i)
    "sbit":  0x6,
    "sbiti": 0x7,
    "neg":   0x8,
    "not":   0x9,
    "subp":  0xb,
    "abs":   0xc,
    "com":   0xd,
    "ibit":  0xe,
    "addp":  0xf,
}

# Format 7: 3-byte basic instruction (byte0 = 0xce, gen1[23:19], gen2[18:14], op[13:10], i[9:8])
_FMT7_OPS = {
    "movm": 0x0,  # block1, block2, length(disp = (num-1)*i)
    "cmpm": 0x1,  # block1, block2, length(disp = (num-1)*i)
    "inss": 0x2,  # src, base, offset, length (imm byte (off<<5)|(len-1))
    "exts": 0x3,  # base, dest, offset, length (imm byte (off<<5)|(len-1))
    "mul":  0x8,
    "mei":  0x9,
    "dei":  0xb,
    "quo":  0xc,
    "rem":  0xd,
    "mod":  0xe,
    "div":  0xf,
}

# Format 7 fixed-size MOVX / MOVZ (byte0 = 0xce)
_FMT7_MOVXZ = {
    "movxbw": (0x4, 0, 1, 2),  # op=0100, i=00, src_sz=1, dst_sz=2
    "movzbw": (0x5, 0, 1, 2),  # op=0101, i=00
    "movzbd": (0x6, 0, 1, 4),  # op=0110, i=00
    "movzwd": (0x6, 1, 2, 4),  # op=0110, i=01
    "movxbd": (0x7, 0, 1, 4),  # op=0111, i=00
    "movxwd": (0x7, 1, 2, 4),  # op=0111, i=01
}

# Format 11: 3-byte FPU instruction (byte0 = 0xbe, gen1[23:19], gen2[18:14], op[13:9], f[8])
_FMT11_OPS = {
    "add": 0x00,  # 00000 f
    "mov": 0x02,  # 00010 f
    "cmp": 0x04,  # 00100 f
    "sub": 0x08,  # 01000 f
    "neg": 0x0a,  # 01010 f
    "div": 0x10,  # 10000 f
    "mul": 0x18,  # 11000 f
    "abs": 0x1a,  # 11010 f
}

# Format 12: 3-byte NS32381 extended FPU instruction (byte0 = 0xfe, gen1[23:19], gen2[18:14], op[13:9], f[8])
_FMT12_OPS = {
    "poly":  0x04,  # 00100 f
    "dot":   0x06,  # 00110 f
    "scalb": 0x08,  # 01000 f
    "logb":  0x0a,  # 01010 f
}

# Format 9: 3-byte FPU conversion / status (byte0 = 0x3e)
_FMT9_FI_OPS = {
    "round": 0x4,  # 100 f i
    "trunc": 0x5,  # 101 f i
    "floor": 0x7,  # 111 f i
}

# Format 1: 1-byte basic instructions (bits 7..4 = op, bits 3..0 = 0010)
_FMT1_NOARG = {
    "reti": 0x52,
    "nop":  0xa2,
    "wait": 0xb2,
    "dia":  0xc2,
    "flag": 0xd2,
    "svc":  0xe2,
    "bpt":  0xf2,
}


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


def _split_operands(text: str) -> list[str]:
    """Split comma-separated operands, keeping (...) and [...] and \"...\" intact."""
    parts: list[str] = []
    cur: list[str] = []
    depth_p = 0
    depth_b = 0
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
        elif ch == "(":
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p -= 1
            cur.append(ch)
        elif ch == "[":
            depth_b += 1
            cur.append(ch)
        elif ch == "]":
            depth_b -= 1
            cur.append(ch)
        elif ch == "," and depth_p == 0 and depth_b == 0:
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
            esc_map = {
                "n": 10, "r": 13, "t": 9, "0": 0,
                "\\": 92, '"': 34, "'": 39,
            }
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


def _encode_disp(val: int, min_bytes: int = 1) -> bytes:
    """Encode an NS32000 big-endian signed displacement (1, 2, or 4 bytes)."""
    # Wrap 32-bit unsigned addresses in 0xe0000000..0xffffffff to signed negative
    if val >= 0xe0000000 and val <= 0xffffffff:
        val -= 0x100000000
    if min_bytes <= 1 and -64 <= val <= 63:
        return bytes([val & 0x7f])
    if min_bytes <= 2 and -8192 <= val <= 8191:
        u = (val & 0x3fff) | 0x8000
        return struct.pack(">H", u)
    if -520093696 <= val <= 536870911:
        u = (val & 0x3fffffff) | 0xc0000000
        return struct.pack(">I", u)
    raise ValueError(f"NS32000 displacement out of 30-bit signed range: {val:#x}")


def _disp_size_for(val: int, min_bytes: int = 1) -> int:
    return len(_encode_disp(val, min_bytes))


def _encode_imm(val: int, nbytes: int) -> bytes:
    """Encode an NS32000 big-endian immediate operand of 1, 2, 4, or 8 bytes."""
    if nbytes == 1:
        return bytes([val & 0xff])
    if nbytes == 2:
        return struct.pack(">H", val & 0xffff)
    if nbytes == 4:
        return struct.pack(">I", val & 0xffffffff)
    if nbytes == 8:
        return struct.pack(">Q", val & 0xffffffffffffffff)
    raise ValueError(f"bad immediate byte width: {nbytes}")


def _parse_reglist(tok: str, reverse: bool = False) -> int:
    """Parse `[r0, r2, r7]` into an 8-bit register mask (reversed for RESTORE/EXIT)."""
    s = tok.strip()
    if not (s.startswith("[") and s.endswith("]")):
        raise ValueError(f"expected register list [...], got {tok!r}")
    inner = s[1:-1].strip()
    if not inner:
        return 0
    mask = 0
    for part in inner.split(","):
        r = part.strip().lower()
        if not (len(r) == 2 and r[0] == "r" and r[1] in "01234567"):
            raise ValueError(f"invalid register in list: {part!r}")
        idx = int(r[1])
        bit = (7 - idx) if reverse else idx
        mask |= 1 << bit
    return mask


def _parse_cfglist(tok: str) -> int:
    """Parse SETCFG `[i, f, m, c]` into a 4-bit mask (I=0, F=1, M=2, C=3)."""
    s = tok.strip()
    if not (s.startswith("[") and s.endswith("]")):
        raise ValueError(f"expected cfg list [...], got {tok!r}")
    inner = s[1:-1].strip()
    if not inner:
        return 0
    bits = {"i": 1, "f": 2, "m": 4, "c": 8}
    mask = 0
    for part in inner.split(","):
        k = part.strip().lower()
        if k not in bits:
            raise ValueError(f"invalid CFG bit: {part!r}")
        mask |= bits[k]
    return mask


def _parse_str_opts(ops: list[str]) -> tuple[int, int]:
    """Parse string instruction options (B, U, W) -> (uw_bits, b_bit)."""
    uw = 0
    b = 0
    for tok in ops:
        for part in tok.replace(",", " ").split():
            p = part.strip().lower()
            if not p:
                continue
            if p == "b":
                b = 1
            elif p == "u":
                uw = 3
            elif p == "w":
                uw = 1
            else:
                raise ValueError(f"invalid string option: {part!r}")
    return uw, b


def _parse_cinv_opts(tok: str) -> int:
    """Parse CINV options (combinations of A, I, D) -> 3-bit mask (A=4, I=2, D=1)."""
    s = tok.strip().lower()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    bits = {"a": 4, "i": 2, "d": 1}
    mask = 0
    for part in s.replace(",", " ").split():
        for ch in part:
            if ch not in bits:
                raise ValueError(f"invalid CINV option: {tok!r}")
            mask |= bits[ch]
    return mask


@dataclass
class _GenEnc:
    gen: int             # 5-bit addressing mode code
    index_byte: int | None
    ext: bytes           # addressing extension bytes (BE disps or BE imm)


class Ns32kAssembler:
    def __init__(self) -> None:
        self._sources: list[str] = []

    def add_source(self, src: str) -> None:
        self._sources.append(src)

    def _eval_expr(
        self,
        expr: str,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[tuple[int, int]]],
        allow_unresolved: bool = False,
    ) -> tuple[int, bool]:
        """Evaluate an integer/symbol expression. Returns (value, is_relocatable)."""
        cur_idx = getattr(self, "_cur_idx", -1)
        expr = expr.strip()
        if expr == ".":
            return cur_pc, True

        tokens = re.findall(r"[A-Za-z_.][A-Za-z0-9_.$]*|\d+[fb]|0x[0-9a-fA-F]+|0b[01]+|\d+|<<|>>|[+\-*/%&|^~()]", expr)
        if not tokens:
            raise ValueError(f"empty expression: {expr!r}")

        out_tokens: list[str] = []
        sym_refs: list[tuple[str, int]] = []  # track sign for reloc detection
        sign = 1
        for tok in tokens:
            if tok == "+":
                sign = 1
                out_tokens.append(tok)
            elif tok == "-":
                sign = -1
                out_tokens.append(tok)
            elif tok in ("*", "/", "%", "&", "|", "^", "~", "<<", ">>", "(", ")"):
                out_tokens.append(tok)
            elif re.fullmatch(r"\d+[fb]", tok):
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
                        sym_refs.append((tok, sign))
                        continue
                    raise KeyError(f"unresolved local label {tok} at {cur_pc:#x} (stmt {cur_idx})")
                out_tokens.append(str(target))
                sym_refs.append((tok, sign))
            elif re.fullmatch(r"0x[0-9a-fA-F]+|0b[01]+|\d+", tok):
                out_tokens.append(str(int(tok, 0)))
            else:
                if tok in syms:
                    out_tokens.append(str(syms[tok]))
                    # Symbols from .equ are non-relocatable; labels are relocatable
                    if tok in self._label_syms:
                        sym_refs.append((tok, sign))
                elif allow_unresolved:
                    out_tokens.append("0")
                    sym_refs.append((tok, sign))
                else:
                    raise KeyError(f"undefined symbol {tok!r} in {expr!r}")

        py_expr = " ".join(out_tokens)
        val = self._safe_eval_int(py_expr)
        # Net relocatable label weight (+1 means relocatable address, 0 means difference/constant)
        net = sum(s for _, s in sym_refs)
        return val, (net == 1)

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
                a = _ev(n.left)
                b = _ev(n.right)
                if isinstance(n.op, ast.Add):
                    return a + b
                if isinstance(n.op, ast.Sub):
                    return a - b
                if isinstance(n.op, ast.Mult):
                    return a * b
                if isinstance(n.op, ast.FloorDiv) or isinstance(n.op, ast.Div):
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

    def _parse_gen(
        self,
        tok: str,
        imm_bytes: int,
        is_fp: bool,
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[int]],
        min_d1: int,
        min_d2: int,
        allow_unresolved: bool,
    ) -> tuple[_GenEnc, int, int]:
        """
        Parse any NS32000 general addressing mode operand.
        Returns (_GenEnc, used_d1_size, used_d2_size).
        """
        s = tok.strip()
        # Check for scaled indexing suffix: `<base>[rN:b|w|d|q]`
        idx_m = re.match(r"^(.*)\[\s*([rR][0-7])\s*:\s*([bBwWdDqQ])\s*\]$", s)
        if idx_m:
            base_str = idx_m.group(1).strip()
            idx_reg = int(idx_m.group(2)[1])
            scale_ch = idx_m.group(3).lower()
            base_enc, ud1, ud2 = self._parse_gen(
                base_str, imm_bytes, False, syms, cur_pc, num_labels,
                min_d1, min_d2, allow_unresolved,
            )
            if base_enc.index_byte is not None:
                raise ValueError(f"nested scaled indexing not allowed: {tok!r}")
            if base_enc.gen == 0x14:
                raise ValueError(f"immediate mode cannot be scaled-indexed: {tok!r}")
            scale_mode = _SCALE_MODES[scale_ch]
            index_byte = ((base_enc.gen & 0x1f) << 3) | (idx_reg & 7)
            return _GenEnc(scale_mode, index_byte, base_enc.ext), ud1, ud2

        sl = s.lower()
        # Register direct: r0..r7 or f0..f7
        if re.fullmatch(r"r[0-7]", sl):
            return _GenEnc(int(sl[1]), None, b""), 0, 0
        if is_fp and re.fullmatch(r"f[0-7]", sl):
            return _GenEnc(int(sl[1]), None, b""), 0, 0
        # Top of stack
        if sl == "tos":
            return _GenEnc(0x17, None, b""), 0, 0

        # Immediate with explicit `$` prefix
        if s.startswith("$"):
            val, _ = self._eval_expr(s[1:], syms, cur_pc, num_labels, allow_unresolved)
            return _GenEnc(0x14, None, _encode_imm(val, imm_bytes)), 0, 0

        # Absolute mode: `@expr`
        if s.startswith("@"):
            val, _ = self._eval_expr(s[1:], syms, cur_pc, num_labels, allow_unresolved)
            d = _encode_disp(val, min_d1)
            return _GenEnc(0x15, None, d), len(d), 0

        # External mode: `ext(disp1)+disp2` or `ext(disp1)`
        ext_m = re.match(r"^[eE][xX][tT]\s*\((.+)\)\s*(?:\+\s*(.+))?$", s)
        if ext_m:
            v1, _ = self._eval_expr(ext_m.group(1), syms, cur_pc, num_labels, allow_unresolved)
            v2 = 0
            if ext_m.group(2):
                v2, _ = self._eval_expr(ext_m.group(2), syms, cur_pc, num_labels, allow_unresolved)
            d1 = _encode_disp(v1, min_d1)
            d2 = _encode_disp(v2, min_d2)
            return _GenEnc(0x16, None, d1 + d2), len(d1), len(d2)

        # Memory relative: `disp2(disp1(fp|sp|sb))`
        mrel_m = re.match(r"^(.*)\(\s*(.*)\(\s*(fp|sp|sb)\s*\)\s*\)$", s, re.IGNORECASE)
        if mrel_m:
            d2_str = mrel_m.group(1).strip() or "0"
            d1_str = mrel_m.group(2).strip() or "0"
            base_reg = mrel_m.group(3).lower()
            mode = {"fp": 0x10, "sp": 0x11, "sb": 0x12}[base_reg]
            v1, _ = self._eval_expr(d1_str, syms, cur_pc, num_labels, allow_unresolved)
            v2, _ = self._eval_expr(d2_str, syms, cur_pc, num_labels, allow_unresolved)
            d1 = _encode_disp(v1, min_d1)
            d2 = _encode_disp(v2, min_d2)
            return _GenEnc(mode, None, d1 + d2), len(d1), len(d2)

        # Register relative or Memory space: `disp(r0..r7|fp|sp|sb|pc)`
        rel_m = re.match(r"^(.*)\(\s*(r[0-7]|fp|sp|sb|pc)\s*\)$", s, re.IGNORECASE)
        if rel_m:
            d_str = rel_m.group(1).strip() or "0"
            base = rel_m.group(2).lower()
            if base == "pc":
                val, is_rel = self._eval_expr(d_str, syms, cur_pc, num_labels, allow_unresolved)
                # If expression is a label/address, compute PC-relative offset from instruction start!
                # If expression is a plain numeric offset (e.g. `8(pc)`), use directly.
                if is_rel:
                    disp_val = 0 if (allow_unresolved and val == 0 and d_str not in syms) else (val - cur_pc)
                else:
                    disp_val = val
                d = _encode_disp(disp_val, min_d1)
                return _GenEnc(0x1b, None, d), len(d), 0
            val, _ = self._eval_expr(d_str, syms, cur_pc, num_labels, allow_unresolved)
            d = _encode_disp(val, min_d1)
            if base.startswith("r"):
                return _GenEnc(0x08 + int(base[1]), None, d), len(d), 0
            mode = {"fp": 0x18, "sp": 0x19, "sb": 0x1a}[base]
            return _GenEnc(mode, None, d), len(d), 0

        # Plain numeric/symbolic expression -> immediate mode
        val, _ = self._eval_expr(s, syms, cur_pc, num_labels, allow_unresolved)
        return _GenEnc(0x14, None, _encode_imm(val, imm_bytes)), 0, 0

    def _encode_insn(
        self,
        mnem: str,
        ops: list[str],
        syms: dict[str, int],
        cur_pc: int,
        num_labels: dict[int, list[int]],
        min_sizes: list[int],
        allow_unresolved: bool,
    ) -> tuple[bytes, list[int]]:
        """
        Encode one NS32000 instruction.
        min_sizes is a 5-slot list [opA_d1, opA_d2, opB_d1, opB_d2, implied_d].
        Returns (encoded_bytes, new_min_sizes).
        """
        m = mnem.lower()
        used = list(min_sizes)

        def pgen(idx: int, tok: str, imm_bytes: int, is_fp: bool = False) -> _GenEnc:
            md1 = used[idx * 2]
            md2 = used[idx * 2 + 1]
            enc, ud1, ud2 = self._parse_gen(
                tok, imm_bytes, is_fp, syms, cur_pc, num_labels,
                md1, md2, allow_unresolved,
            )
            if ud1 > used[idx * 2]:
                used[idx * 2] = ud1
            if ud2 > used[idx * 2 + 1]:
                used[idx * 2 + 1] = ud2
            return enc

        def pdisp_target(tok: str) -> bytes:
            s = tok.strip()
            if s.startswith("*+"):
                val, _ = self._eval_expr(s[2:], syms, cur_pc, num_labels, allow_unresolved)
                disp = val
            elif s.startswith("*-"):
                val, _ = self._eval_expr(s[2:], syms, cur_pc, num_labels, allow_unresolved)
                disp = -val
            else:
                val, is_rel = self._eval_expr(s, syms, cur_pc, num_labels, allow_unresolved)
                if is_rel:
                    disp = 0 if (allow_unresolved and val == 0) else (val - cur_pc)
                else:
                    disp = val
            d = _encode_disp(disp, used[4])
            if len(d) > used[4]:
                used[4] = len(d)
            return d

        def pdisp_val(tok: str) -> bytes:
            val, _ = self._eval_expr(tok, syms, cur_pc, num_labels, allow_unresolved)
            d = _encode_disp(val, used[4])
            if len(d) > used[4]:
                used[4] = len(d)
            return d

        def emit_exts(*gens: _GenEnc, implied: bytes = b"") -> bytes:
            b = bytearray()
            for g in gens:
                if g.index_byte is not None:
                    b.append(g.index_byte)
            for g in gens:
                b.extend(g.ext)
            b.extend(implied)
            return bytes(b)

        def pack16(w: int) -> bytes:
            return struct.pack("<H", w & 0xffff)

        def pack24(w: int) -> bytes:
            return bytes([w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff])

        # --- Format 0: Bcond / BR ---
        if m == "br":
            if len(ops) != 1:
                raise ValueError("br expects 1 operand")
            return bytes([0xea]) + pdisp_target(ops[0]), used
        if len(m) == 3 and m[0] == "b" and m[1:] in _COND_CODES:
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            cc = _COND_CODES[m[1:]]
            return bytes([(cc << 4) | 0x0a]) + pdisp_target(ops[0]), used

        # --- Format 1: 1-byte control/stack instructions ---
        if m in _FMT1_NOARG:
            if ops:
                raise ValueError(f"{m} takes no operands")
            return bytes([_FMT1_NOARG[m]]), used
        if m == "bsr":
            if len(ops) != 1:
                raise ValueError("bsr expects 1 operand")
            return bytes([0x02]) + pdisp_target(ops[0]), used
        if m in ("ret", "cxp", "rxp", "rett"):
            op_byte = {"ret": 0x12, "cxp": 0x22, "rxp": 0x32, "rett": 0x42}[m]
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            return bytes([op_byte]) + pdisp_val(ops[0]), used
        if m == "save":
            if len(ops) != 1:
                raise ValueError("save expects 1 operand [regs]")
            return bytes([0x62, _parse_reglist(ops[0], reverse=False)]), used
        if m == "restore":
            if len(ops) != 1:
                raise ValueError("restore expects 1 operand [regs]")
            return bytes([0x72, _parse_reglist(ops[0], reverse=True)]), used
        if m == "enter":
            if len(ops) != 2:
                raise ValueError("enter expects 2 operands: [regs], disp")
            mask = _parse_reglist(ops[0], reverse=False)
            d = pdisp_val(ops[1])
            return bytes([0x82, mask]) + d, used
        if m == "exit":
            if len(ops) != 1:
                raise ValueError("exit expects 1 operand [regs]")
            return bytes([0x92, _parse_reglist(ops[0], reverse=True)]), used

        # --- Format 2: ADDQi, CMPQi, MOVQi, ACBi, Scondi, LPRi, SPRi ---
        if m[:-1] in _FMT2_QUICK and m[-1] in _I_CODE:
            stem, sz = m[:-1], m[-1]
            ic = _I_CODE[sz]
            ib = _I_BYTES[sz]
            if stem == "acb":
                if len(ops) != 3:
                    raise ValueError(f"{m} expects 3 operands: inc, index, dest")
                q, _ = self._eval_expr(ops[0].lstrip("$"), syms, cur_pc, num_labels, allow_unresolved)
                if not (-8 <= q <= 7):
                    raise ValueError(f"{m} quick value {q} out of [-8, 7]")
                g = pgen(0, ops[1], ib)
                d = pdisp_target(ops[2])
                w = (g.gen << 11) | ((q & 0xf) << 7) | _FMT2_QUICK[stem] | ic
                return pack16(w) + emit_exts(g, implied=d), used
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands: quick, dest")
            q, _ = self._eval_expr(ops[0].lstrip("$"), syms, cur_pc, num_labels, allow_unresolved)
            if not (-8 <= q <= 7):
                raise ValueError(f"{m} quick value {q} out of [-8, 7]")
            g = pgen(0, ops[1], ib)
            w = (g.gen << 11) | ((q & 0xf) << 7) | _FMT2_QUICK[stem] | ic
            return pack16(w) + emit_exts(g), used

        if len(m) == 4 and m[0] == "s" and m[1:3] in _COND_CODES and m[3] in _I_CODE:
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            cc = _COND_CODES[m[1:3]]
            sz = m[3]
            g = pgen(0, ops[0], _I_BYTES[sz])
            w = (g.gen << 11) | (cc << 7) | 0x3c | _I_CODE[sz]
            return pack16(w) + emit_exts(g), used

        if m[:-1] in ("lpr", "spr") and m[-1] in _I_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands: procreg, gen")
            pr = ops[0].strip().lower()
            if pr not in _PROCREGS:
                raise ValueError(f"unknown processor register {ops[0]!r}")
            sz = m[-1]
            g = pgen(0, ops[1], _I_BYTES[sz])
            base = 0x6c if m[:-1] == "lpr" else 0x2c
            w = (g.gen << 11) | (_PROCREGS[pr] << 7) | base | _I_CODE[sz]
            return pack16(w) + emit_exts(g), used

        # --- Format 3: ADJSPi, CASEi, JUMP, JSR, CXPD, BICPSR*, BISPSR* ---
        if m[:-1] in _FMT3_I and m[-1] in _I_CODE:
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            sz = m[-1]
            g = pgen(0, ops[0], _I_BYTES[sz])
            w = (g.gen << 11) | _FMT3_I[m[:-1]] | _I_CODE[sz]
            return pack16(w) + emit_exts(g), used

        if m in _FMT3_FIXED:
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            ib = 1 if m.endswith("b") else (2 if m.endswith("w") else 4)
            g = pgen(0, ops[0], ib)
            w = (g.gen << 11) | _FMT3_FIXED[m]
            return pack16(w) + emit_exts(g), used

        # --- Format 4: ADDR & 2-operand ALU ---
        if m == "addr":
            if len(ops) != 2:
                raise ValueError("addr expects 2 operands")
            g1 = pgen(0, ops[0], 4)
            g2 = pgen(1, ops[1], 4)
            w = (g1.gen << 11) | (g2.gen << 6) | 0x27
            return pack16(w) + emit_exts(g1, g2), used

        if len(m) >= 3 and m[:-1] in _FMT4_OPS and m[-1] in _I_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            sz = m[-1]
            ib = _I_BYTES[sz]
            g1 = pgen(0, ops[0], ib)
            g2 = pgen(1, ops[1], ib)
            w = (g1.gen << 11) | (g2.gen << 6) | _FMT4_OPS[m[:-1]] | _I_CODE[sz]
            return pack16(w) + emit_exts(g1, g2), used

        # --- Format 5: String instructions & SETCFG ---
        if m == "setcfg":
            if len(ops) != 1:
                raise ValueError("setcfg expects 1 operand [I,F,M,C]")
            cfg = _parse_cfglist(ops[0])
            w = (cfg << 15) | 0x0b0e
            return pack24(w), used

        if m in ("movsb", "movsw", "movsd", "movst",
                 "cmpsb", "cmpsw", "cmpsd", "cmpst",
                 "skpsb", "skpsw", "skpsd", "skpst"):
            kind = {"movs": 0, "cmps": 1, "skps": 3}[m[:4]]
            t_bit = 1 if m[4] == "t" else 0
            ic = 0 if t_bit else _I_CODE[m[4]]
            uw, b = _parse_str_opts(ops)
            w = (uw << 17) | (b << 16) | (t_bit << 15) | (kind << 10) | (ic << 8) | 0x0e
            return pack24(w), used

        # --- Format 6 (prefix 0x4e) ---
        if len(m) >= 3 and m[:-1] in _FMT6_OPS and m[-1] in _I_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            stem, sz = m[:-1], m[-1]
            ib = _I_BYTES[sz]
            ib1 = 1 if stem in ("rot", "ash", "lsh") else ib
            g1 = pgen(0, ops[0], ib1)
            g2 = pgen(1, ops[1], ib)
            w = (g1.gen << 19) | (g2.gen << 14) | (_FMT6_OPS[stem] << 10) | (_I_CODE[sz] << 8) | 0x4e
            return pack24(w) + emit_exts(g1, g2), used

        # --- Format 7 (prefix 0xce) ---
        if m in _FMT7_MOVXZ:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            op4, ic, sz1, sz2 = _FMT7_MOVXZ[m]
            g1 = pgen(0, ops[0], sz1)
            g2 = pgen(1, ops[1], sz2)
            w = (g1.gen << 19) | (g2.gen << 14) | (op4 << 10) | (ic << 8) | 0xce
            return pack24(w) + emit_exts(g1, g2), used

        if len(m) >= 3 and m[:-1] in _FMT7_OPS and m[-1] in _I_CODE:
            stem, sz = m[:-1], m[-1]
            ic = _I_CODE[sz]
            ib = _I_BYTES[sz]
            if stem in ("movm", "cmpm"):
                if len(ops) != 3:
                    raise ValueError(f"{m} expects 3 operands: block1, block2, length")
                g1 = pgen(0, ops[0], ib)
                g2 = pgen(1, ops[1], ib)
                num, _ = self._eval_expr(ops[2].lstrip("$"), syms, cur_pc, num_labels, allow_unresolved)
                if num < 1 or num * ib > 16:
                    raise ValueError(f"{m} length {num} out of range (1..{16 // ib})")
                d = _encode_disp((num - 1) * ib, 1)
                w = (g1.gen << 19) | (g2.gen << 14) | (_FMT7_OPS[stem] << 10) | (ic << 8) | 0xce
                return pack24(w) + emit_exts(g1, g2, implied=d), used
            if stem in ("exts", "inss"):
                if len(ops) != 4:
                    raise ValueError(f"{m} expects 4 operands: op1, op2, offset, length")
                g1 = pgen(0, ops[0], ib)
                g2 = pgen(1, ops[1], ib)
                off, _ = self._eval_expr(ops[2].lstrip("$"), syms, cur_pc, num_labels, allow_unresolved)
                ln, _ = self._eval_expr(ops[3].lstrip("$"), syms, cur_pc, num_labels, allow_unresolved)
                if not (0 <= off <= 7 and 1 <= ln <= 32):
                    raise ValueError(f"{m} invalid offset={off}, length={ln}")
                imm_b = bytes([((off & 7) << 5) | ((ln - 1) & 0x1f)])
                w = (g1.gen << 19) | (g2.gen << 14) | (_FMT7_OPS[stem] << 10) | (ic << 8) | 0xce
                return pack24(w) + emit_exts(g1, g2, implied=imm_b), used
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            g1 = pgen(0, ops[0], ib)
            g2 = pgen(1, ops[1], ib)
            w = (g1.gen << 19) | (g2.gen << 14) | (_FMT7_OPS[stem] << 10) | (ic << 8) | 0xce
            return pack24(w) + emit_exts(g1, g2), used

        # --- Format 8 (prefix 0x2e, 0x6e, 0xae, 0xee) ---
        if m in ("extb", "extw", "extd"):
            if len(ops) != 4:
                raise ValueError(f"{m} expects 4 operands: offset_reg, base, dest, length")
            r = ops[0].strip().lower()
            if not re.fullmatch(r"r[0-7]", r):
                raise ValueError(f"{m} offset must be r0..r7, got {ops[0]!r}")
            reg = int(r[1])
            sz = m[3]
            g1 = pgen(0, ops[1], _I_BYTES[sz])
            g2 = pgen(1, ops[2], _I_BYTES[sz])
            d = pdisp_val(ops[3].lstrip("$"))
            w = (g1.gen << 19) | (g2.gen << 14) | (reg << 11) | (_I_CODE[sz] << 8) | 0x2e
            return pack24(w) + emit_exts(g1, g2, implied=d), used

        if m in ("insb", "insw", "insd"):
            if len(ops) != 4:
                raise ValueError(f"{m} expects 4 operands: offset_reg, src, base, length")
            r = ops[0].strip().lower()
            if not re.fullmatch(r"r[0-7]", r):
                raise ValueError(f"{m} offset must be r0..r7, got {ops[0]!r}")
            reg = int(r[1])
            sz = m[3]
            g1 = pgen(0, ops[1], _I_BYTES[sz])
            g2 = pgen(1, ops[2], _I_BYTES[sz])
            d = pdisp_val(ops[3].lstrip("$"))
            w = (g1.gen << 19) | (g2.gen << 14) | (reg << 11) | (_I_CODE[sz] << 8) | 0xae
            return pack24(w) + emit_exts(g1, g2, implied=d), used

        if m in ("indexb", "indexw", "indexd"):
            if len(ops) != 3:
                raise ValueError(f"{m} expects 3 operands: accum_reg, length, index")
            r = ops[0].strip().lower()
            if not re.fullmatch(r"r[0-7]", r):
                raise ValueError(f"{m} accum must be r0..r7")
            reg = int(r[1])
            sz = m[5]
            ib = _I_BYTES[sz]
            g1 = pgen(0, ops[1], ib)
            g2 = pgen(1, ops[2], ib)
            w = (g1.gen << 19) | (g2.gen << 14) | (reg << 11) | (1 << 10) | (_I_CODE[sz] << 8) | 0x2e
            return pack24(w) + emit_exts(g1, g2), used

        if m in ("checkb", "checkw", "checkd"):
            if len(ops) != 3:
                raise ValueError(f"{m} expects 3 operands: dest_reg, bounds, src")
            r = ops[0].strip().lower()
            if not re.fullmatch(r"r[0-7]", r):
                raise ValueError(f"{m} dest must be r0..r7")
            reg = int(r[1])
            sz = m[5]
            ib = _I_BYTES[sz]
            g1 = pgen(0, ops[1], ib)
            g2 = pgen(1, ops[2], ib)
            w = (g1.gen << 19) | (g2.gen << 14) | (reg << 11) | (_I_CODE[sz] << 8) | 0xee
            return pack24(w) + emit_exts(g1, g2), used

        if m == "cvtp":
            if len(ops) != 3:
                raise ValueError("cvtp expects 3 operands: offset_reg, base, dest")
            r = ops[0].strip().lower()
            if not re.fullmatch(r"r[0-7]", r):
                raise ValueError("cvtp offset must be r0..r7")
            reg = int(r[1])
            g1 = pgen(0, ops[1], 4)
            g2 = pgen(1, ops[2], 4)
            w = (g1.gen << 19) | (g2.gen << 14) | (reg << 11) | 0x036e
            return pack24(w) + emit_exts(g1, g2), used

        if m in ("ffsb", "ffsw", "ffsd"):
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands: base, offset")
            sz = m[3]
            g1 = pgen(0, ops[0], _I_BYTES[sz])
            g2 = pgen(1, ops[1], 1)
            w = (g1.gen << 19) | (g2.gen << 14) | (0x1 << 10) | (_I_CODE[sz] << 8) | 0x6e
            return pack24(w) + emit_exts(g1, g2), used

        if m in ("movsub", "movsuw", "movsud", "movusb", "movusw", "movusd"):
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            sz = m[5]
            op4 = 0x3 if m.startswith("movsu") else 0x7
            g1 = pgen(0, ops[0], _I_BYTES[sz])
            g2 = pgen(1, ops[1], _I_BYTES[sz])
            w = (g1.gen << 19) | (g2.gen << 14) | (op4 << 10) | (_I_CODE[sz] << 8) | 0xae
            return pack24(w) + emit_exts(g1, g2), used

        # --- Format 14 (MMU / Cache: prefix 0x1e) ---
        if m == "cinv":
            if len(ops) != 2:
                raise ValueError("cinv expects 2 operands: options, src")
            opts = _parse_cinv_opts(ops[0])
            g = pgen(0, ops[1], 4)
            w = (g.gen << 19) | (opts << 15) | 0x271e
            return pack24(w) + emit_exts(g), used

        if m in ("rdval", "wrval"):
            if len(ops) != 1:
                raise ValueError(f"{m} expects 1 operand")
            g = pgen(0, ops[0], 4)
            mid = 0x031e if m == "rdval" else 0x071e
            w = (g.gen << 19) | mid
            return pack24(w) + emit_exts(g), used

        if m in ("lmr", "smr"):
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands: mmureg, gen")
            mr = ops[0].strip().lower()
            if mr not in _MMUREGS:
                raise ValueError(f"unknown MMU register {ops[0]!r}")
            g = pgen(0, ops[1], 4)
            mid = 0x0b1e if m == "lmr" else 0x0f1e
            w = (g.gen << 19) | (_MMUREGS[mr] << 15) | mid
            return pack24(w) + emit_exts(g), used

        # --- Format 9 (FPU conversions & FSR: prefix 0x3e) ---
        if m == "lfsr":
            if len(ops) != 1:
                raise ValueError("lfsr expects 1 operand")
            g = pgen(0, ops[0], 4)
            w = (g.gen << 19) | 0x0f3e
            return pack24(w) + emit_exts(g), used

        if m == "sfsr":
            if len(ops) != 1:
                raise ValueError("sfsr expects 1 operand")
            g = pgen(0, ops[0], 4)
            # Note: SFSR places dest in gen2 (bits 18..14), bits 13..8 = 0x37!
            w = (g.gen << 14) | 0x373e
            return pack24(w) + emit_exts(g), used

        if m == "movfl":
            if len(ops) != 2:
                raise ValueError("movfl expects 2 operands")
            g1 = pgen(0, ops[0], 4, is_fp=True)
            g2 = pgen(1, ops[1], 8, is_fp=True)
            w = (g1.gen << 19) | (g2.gen << 14) | 0x1b3e
            return pack24(w) + emit_exts(g1, g2), used

        if m == "movlf":
            if len(ops) != 2:
                raise ValueError("movlf expects 2 operands")
            g1 = pgen(0, ops[0], 8, is_fp=True)
            g2 = pgen(1, ops[1], 4, is_fp=True)
            w = (g1.gen << 19) | (g2.gen << 14) | 0x163e
            return pack24(w) + emit_exts(g1, g2), used

        # MOVif: movbf, movwf, movdf, movbl, movwl, movdl
        if len(m) == 5 and m[:3] == "mov" and m[3] in _I_CODE and m[4] in _F_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            ic = _I_CODE[m[3]]
            fc = _F_CODE[m[4]]
            g1 = pgen(0, ops[0], _I_BYTES[m[3]], is_fp=False)
            g2 = pgen(1, ops[1], _F_BYTES[m[4]], is_fp=True)
            w = (g1.gen << 19) | (g2.gen << 14) | (fc << 10) | (ic << 8) | 0x3e
            return pack24(w) + emit_exts(g1, g2), used

        # ROUNDfi, TRUNCfi, FLOORfi
        if len(m) == 7 and m[:5] in _FMT9_FI_OPS and m[5] in _F_CODE and m[6] in _I_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            op3 = _FMT9_FI_OPS[m[:5]]
            fc = _F_CODE[m[5]]
            ic = _I_CODE[m[6]]
            g1 = pgen(0, ops[0], _F_BYTES[m[5]], is_fp=True)
            g2 = pgen(1, ops[1], _I_BYTES[m[6]], is_fp=False)
            w = (g1.gen << 19) | (g2.gen << 14) | (op3 << 11) | (fc << 10) | (ic << 8) | 0x3e
            return pack24(w) + emit_exts(g1, g2), used

        # --- Format 11 (NS32081/NS32381 FPU arithmetic: prefix 0xbe) ---
        if len(m) == 4 and m[:3] in _FMT11_OPS and m[3] in _F_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            fc = _F_CODE[m[3]]
            fb = _F_BYTES[m[3]]
            g1 = pgen(0, ops[0], fb, is_fp=True)
            g2 = pgen(1, ops[1], fb, is_fp=True)
            w = (g1.gen << 19) | (g2.gen << 14) | (_FMT11_OPS[m[:3]] << 9) | (fc << 8) | 0xbe
            return pack24(w) + emit_exts(g1, g2), used

        # --- Format 12 (NS32381 extended FPU: prefix 0xfe) ---
        if len(m) >= 4 and m[:-1] in _FMT12_OPS and m[-1] in _F_CODE:
            if len(ops) != 2:
                raise ValueError(f"{m} expects 2 operands")
            fc = _F_CODE[m[-1]]
            fb = _F_BYTES[m[-1]]
            g1 = pgen(0, ops[0], fb, is_fp=True)
            g2 = pgen(1, ops[1], fb, is_fp=True)
            w = (g1.gen << 19) | (g2.gen << 14) | (_FMT12_OPS[m[:-1]] << 9) | (fc << 8) | 0xfe
            return pack24(w) + emit_exts(g1, g2), used

        raise ValueError(f"unknown NS32000 instruction: {mnem!r} ops={ops!r}")

    def assemble(self) -> Image:
        # Parse all lines into section-ordered IR statements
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
                # Split `;`-separated statements outside quoted strings
                sub_lines: list[str] = []
                cur_s: list[str] = []
                in_q = False
                esc_q = False
                for ch in stripped:
                    if in_q:
                        cur_s.append(ch)
                        if esc_q:
                            esc_q = False
                        elif ch == "\\":
                            esc_q = True
                        elif ch == '"':
                            in_q = False
                    elif ch == '"':
                        in_q = True
                        cur_s.append(ch)
                    elif ch == ";":
                        sub_lines.append("".join(cur_s).strip())
                        cur_s = []
                    else:
                        cur_s.append(ch)
                sub_lines.append("".join(cur_s).strip())
                for line in sub_lines:
                    if not line:
                        continue
                    # Extract labels (possibly multiple on one line)
                    while True:
                        lm = re.match(r"^([A-Za-z_.][A-Za-z0-9_.$]*|\d+):\s*(.*)$", line)
                        if not lm:
                            break
                        lbl = lm.group(1)
                        sections[cur_sec].append(("label", lbl))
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
                            s = arg.split(",")[0].strip().strip('"')
                            if s.startswith(".rodata"):
                                cur_sec = ".rodata"
                            elif s.startswith(".data"):
                                cur_sec = ".data"
                            elif s.startswith(".bss"):
                                cur_sec = ".bss"
                            else:
                                cur_sec = ".text"
                        elif d in (".globl", ".global", ".type", ".size", ".file", ".ident"):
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
                        parts = line.split(None, 1)
                        mnem = parts[0]
                        ops = _split_operands(parts[1]) if len(parts) > 1 else []
                        sections[cur_sec].append(("insn", (mnem, ops, line)))

        # Concatenate sections in canonical order: .text, .rodata, .data, then .bss
        stmts: list[tuple[str, str, Any]] = []
        for sname in (".text", ".rodata", ".data"):
            for kind, payload in sections[sname]:
                stmts.append((sname, kind, payload))
        bss_stmts = sections[".bss"]

        # Track which symbols are address labels (vs .equ constants)
        self._label_syms: set[str] = {"_image_start", "_image_end", "_bss_start", "_bss_end"}
        for _, kind, payload in stmts:
            if kind == "label" and not payload.isdigit():
                self._label_syms.add(payload)
        for kind, payload in bss_stmts:
            if kind == "label" and not payload.isdigit():
                self._label_syms.add(payload)

        # Monotonic displacement size state per instruction statement
        min_disp: dict[int, list[int]] = {}
        for idx, (_, kind, _) in enumerate(stmts):
            if kind == "insn":
                min_disp[idx] = [1, 1, 1, 1, 1]

        syms: dict[str, int] = {"_image_start": 0}
        num_labels: dict[int, list[tuple[int, int]]] = {}
        self._cur_idx = -1

        def eval_equs() -> None:
            for _ in range(4):
                for k, v in equs.items():
                    try:
                        val, _ = self._eval_expr(v, syms, 0, num_labels, allow_unresolved=False)
                        syms[k] = val
                    except KeyError:
                        pass

        # Fixed-point relaxation passes (guaranteed to converge monotonically in <= 6 passes)
        final_data = bytearray()
        final_relocs: list[int] = []
        final_listing: list[str] = []
        bss_size = 0

        for pass_num in range(10):
            allow_unres = pass_num == 0
            eval_equs()
            new_syms: dict[str, int] = dict(syms)
            new_syms["_image_start"] = 0
            new_num_labels: dict[int, list[tuple[int, int]]] = {}
            data = bytearray()
            relocs32: list[int] = []
            listing: list[str] = []
            changed = False

            for idx, (_, kind, payload) in enumerate(stmts):
                self._cur_idx = idx
                pc = len(data)
                if kind == "label":
                    if payload.isdigit():
                        new_num_labels.setdefault(int(payload), []).append((idx, pc))
                    else:
                        if new_syms.get(payload) != pc:
                            changed = True
                        new_syms[payload] = pc
                    continue

                if kind == "dir":
                    d, arg = payload
                    if d in (".align", ".p2align"):
                        p2 = int(arg.split(",")[0].strip(), 0)
                        al = 1 << p2
                        pad = (-pc) & (al - 1)
                        data.extend(b"\x00" * pad)
                    elif d == ".balign":
                        al = int(arg.split(",")[0].strip(), 0)
                        pad = (-pc) & (al - 1)
                        data.extend(b"\x00" * pad)
                    elif d == ".org":
                        target, _ = self._eval_expr(arg, syms, pc, num_labels, allow_unres)
                        if target < pc:
                            raise ValueError(f".org {target:#x} < current pc {pc:#x}")
                        data.extend(b"\x00" * (target - pc))
                    elif d == ".byte":
                        for item in _split_operands(arg):
                            v, _ = self._eval_expr(item, syms, pc, num_labels, allow_unres)
                            data.append(v & 0xff)
                    elif d in (".short", ".hword", ".word"):
                        for item in _split_operands(arg):
                            v, _ = self._eval_expr(item, syms, pc, num_labels, allow_unres)
                            data.extend(struct.pack("<H", v & 0xffff))
                    elif d in (".long", ".4byte"):
                        for item in _split_operands(arg):
                            v, is_rel = self._eval_expr(item, syms, len(data), num_labels, allow_unres)
                            if is_rel:
                                relocs32.append(len(data))
                            data.extend(struct.pack("<I", v & 0xffffffff))
                    elif d in (".quad", ".8byte"):
                        for item in _split_operands(arg):
                            v, is_rel = self._eval_expr(item, syms, len(data), num_labels, allow_unres)
                            if is_rel:
                                relocs32.append(len(data))
                            data.extend(struct.pack("<Q", v & 0xffffffffffffffff))
                    elif d == ".ascii":
                        data.extend(_parse_c_string(arg))
                    elif d in (".asciz", ".string"):
                        data.extend(_parse_c_string(arg) + b"\x00")
                    elif d in (".space", ".zero"):
                        parts = _split_operands(arg)
                        nbytes, _ = self._eval_expr(parts[0], syms, pc, num_labels, allow_unres)
                        fill = 0
                        if len(parts) > 1:
                            fill, _ = self._eval_expr(parts[1], syms, pc, num_labels, allow_unres)
                        data.extend(bytes([fill & 0xff]) * nbytes)
                    continue

                if kind == "insn":
                    mnem, ops, raw_txt = payload
                    prev_m = min_disp[idx]
                    enc, next_m = self._encode_insn(
                        mnem, ops, syms, pc, num_labels, prev_m, allow_unres,
                    )
                    if next_m != prev_m:
                        min_disp[idx] = next_m
                        changed = True
                    listing.append(f"{pc:06x}: {enc.hex():<20s} {raw_txt}")
                    data.extend(enc)

            # Align end of data to 4 bytes before .bss
            while len(data) % 4 != 0:
                data.append(0)
            image_end = len(data)
            if new_syms.get("_image_end") != image_end:
                changed = True
            new_syms["_image_end"] = image_end
            new_syms["_bss_start"] = image_end

            # Layout .bss
            b_pc = image_end
            for bidx, (kind, payload) in enumerate(bss_stmts):
                self._cur_idx = len(stmts) + bidx
                if kind == "label":
                    if payload.isdigit():
                        new_num_labels.setdefault(int(payload), []).append((self._cur_idx, b_pc))
                    else:
                        if new_syms.get(payload) != b_pc:
                            changed = True
                        new_syms[payload] = b_pc
                elif kind == "dir":
                    d, arg = payload
                    if d in (".align", ".p2align"):
                        al = 1 << int(arg.split(",")[0].strip(), 0)
                        b_pc = (b_pc + al - 1) & ~(al - 1)
                    elif d == ".balign":
                        al = int(arg.split(",")[0].strip(), 0)
                        b_pc = (b_pc + al - 1) & ~(al - 1)
                    elif d in (".space", ".zero"):
                        parts = _split_operands(arg)
                        nbytes, _ = self._eval_expr(parts[0], syms, b_pc, num_labels, allow_unres)
                        b_pc += nbytes
                    else:
                        raise SyntaxError(f"unsupported directive {d!r} in .bss")
            b_pc = (b_pc + 15) & ~15
            if new_syms.get("_bss_end") != b_pc:
                changed = True
            new_syms["_bss_end"] = b_pc

            syms = new_syms
            num_labels = new_num_labels
            eval_equs()
            final_data = data
            final_relocs = relocs32
            final_listing = listing
            bss_size = b_pc - image_end

            if not changed and pass_num >= 1:
                break
        else:
            raise RuntimeError("NS32000 assembler displacement relaxation did not converge")

        return Image(
            data=final_data,
            bss_size=bss_size,
            symbols=syms,
            relocs32=final_relocs,
            listing=final_listing,
        )
