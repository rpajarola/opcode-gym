"""
Self-contained Motorola 68000-family (68000 / 68010 / 68020 / 68030 / 68040 /
68060 + MC68881 / MC68882 FPU) assembler for opcode-gym (MIT License).

Encodings verified directly against:
  - Motorola M68000 Family Programmer's Reference Manual (M68000PM/AD, 1992)
  - Cross-checked against QEMU 8.2.2 m68k disassembler (`qemu-m68k -d in_asm`)

Key M68000 binary encoding rules:
  - Strictly BIG-ENDIAN 16-bit instruction words + optional extension words.
  - All PC-relative displacements (Bcc, BSR, DBcc, d16(PC), d8(PC,Xn), FBcc)
    are relative to the address of the extension word (instruction PC + 2).
  - Bcc / BRA / BSR support .S/.B (8-bit disp in opcode), .W (16-bit disp),
    and .L (32-bit disp, 68020+). Unsized Bcc/BRA/BSR default to .W so base
    68000 binaries stay 100% 68000-compatible without accidental .L emission.
  - MOVEM register mask is automatically reversed for predecrement `-(An)`.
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


_DN = {f"d{i}": i for i in range(8)}
_AN = {f"a{i}": i for i in range(8)}
_AN["sp"] = 7
_AN["fp"] = 6
_FPN = {f"fp{i}": i for i in range(8)}

_CREGS = {
    "sfc": 0x000,
    "dfc": 0x001,
    "cacr": 0x002,
    "tc": 0x003,
    "itt0": 0x004,
    "itt1": 0x005,
    "dtt0": 0x006,
    "dtt1": 0x007,
    "usp": 0x800,
    "vbr": 0x801,
    "caar": 0x802,
    "msp": 0x803,
    "isp": 0x804,
    "mmusr": 0x805,
    "urp": 0x806,
    "srp": 0x807,
    "pcr": 0x808,
}

_CC_CODES = {
    "t": 0x0, "f": 0x1, "hi": 0x2, "ls": 0x3,
    "cc": 0x4, "hs": 0x4, "cs": 0x5, "lo": 0x5,
    "ne": 0x6, "eq": 0x7, "vc": 0x8, "vs": 0x9,
    "pl": 0xa, "mi": 0xb, "ge": 0xc, "lt": 0xd,
    "gt": 0xe, "le": 0xf,
}

_BCC_CODES = {
    "ra": 0x0, "sr": 0x1,
    "hi": 0x2, "ls": 0x3, "cc": 0x4, "hs": 0x4, "cs": 0x5, "lo": 0x5,
    "ne": 0x6, "eq": 0x7, "vc": 0x8, "vs": 0x9,
    "pl": 0xa, "mi": 0xb, "ge": 0xc, "lt": 0xd,
    "gt": 0xe, "le": 0xf,
}

_DBCC_CODES = dict(_CC_CODES)
_DBCC_CODES["ra"] = 0x1  # DBRA == DBF

_FP_FMT = {"l": 0, "s": 1, "x": 2, "p": 3, "w": 4, "d": 5, "b": 6}
_FP_FMT_BYTES = {"l": 4, "s": 4, "x": 12, "p": 12, "w": 2, "d": 8, "b": 1}

_FP_OPMODES = {
    "fmove": 0x00, "fint": 0x01, "fsinh": 0x02, "fintrz": 0x03,
    "fsqrt": 0x04, "flognp1": 0x06, "fetoxm1": 0x08, "ftanh": 0x09,
    "fatan": 0x0a, "fasin": 0x0c, "fatanh": 0x0d, "fsin": 0x0e,
    "ftan": 0x0f, "fetox": 0x10, "ftwotox": 0x11, "ftentox": 0x12,
    "flogn": 0x14, "flog10": 0x15, "flog2": 0x16, "fabs": 0x18,
    "fcosh": 0x19, "fneg": 0x1a, "facos": 0x1c, "fcos": 0x1d,
    "fgetexp": 0x1e, "fgetman": 0x1f, "fdiv": 0x20, "fmod": 0x21,
    "fadd": 0x22, "fmul": 0x23, "fsgldiv": 0x24, "frem": 0x25,
    "fscale": 0x26, "fsglmul": 0x27, "fsub": 0x28, "fcmp": 0x38,
    "ftst": 0x3a,
    # MC68040 / MC68060 single/double precision rounded variants
    "fsmove": 0x40, "fssqrt": 0x41, "fdmove": 0x44, "fdsqrt": 0x45,
    "fsabs": 0x58, "fsneg": 0x5a, "fdabs": 0x5c, "fdneg": 0x5e,
    "fsdiv": 0x60, "fsadd": 0x62, "fsmul": 0x63, "fddiv": 0x64,
    "fdadd": 0x66, "fdmul": 0x67, "fssub": 0x68, "fdsub": 0x6c,
}

_FP_CONDS = {
    "f": 0x00, "eq": 0x01, "ogt": 0x02, "oge": 0x03,
    "olt": 0x04, "ole": 0x05, "ogl": 0x06, "or": 0x07,
    "un": 0x08, "ueq": 0x09, "ugt": 0x0a, "uge": 0x0b,
    "ult": 0x0c, "ule": 0x0d, "ne": 0x0e, "t": 0x0f,
    "sf": 0x10, "seq": 0x11, "gt": 0x12, "ge": 0x13,
    "lt": 0x14, "le": 0x15, "gl": 0x16, "gle": 0x17,
    "ngle": 0x18, "ngl": 0x19, "nle": 0x1a, "nlt": 0x1b,
    "nge": 0x1c, "ngt": 0x1d, "sne": 0x1e, "st": 0x1f,
}

_BF_OPS = {
    "bftst": 0, "bfextu": 1, "bfchg": 2, "bfexts": 3,
    "bfclr": 4, "bfffo": 5, "bfset": 6, "bfins": 7,
}

_SHIFT_OPS = {
    "asr": (0, 0), "asl": (1, 0),
    "lsr": (0, 1), "lsl": (1, 1),
    "roxr": (0, 2), "roxl": (1, 2),
    "ror": (0, 3), "rol": (1, 3),
}

_BIT_OPS = {"btst": 0, "bchg": 1, "bclr": 2, "bset": 3}

_SIZE_CODE_STD = {"b": 0, "w": 1, "l": 2}
_SIZE_CODE_MOVE = {"b": 1, "w": 3, "l": 2}
_SIZE_BYTES = {"b": 1, "w": 2, "l": 4}


def _strip_comments(text: str) -> str:
    # Remove /* ... */ block comments first
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    out_lines: list[str] = []
    for line in text.splitlines():
        in_str = False
        esc = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if esc:
                esc = False
                i += 1
                continue
            if ch == "\\" and in_str:
                esc = True
                i += 1
                continue
            if ch == '"':
                in_str = not in_str
                i += 1
                continue
            if not in_str:
                if ch == ";" or (ch == "/" and i + 1 < len(line) and line[i + 1] == "/"):
                    cut = i
                    break
            i += 1
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _split_operands(s: str) -> list[str]:
    """Split comma-separated operands while respecting (), [], {}, and quotes."""
    s = s.strip()
    if not s:
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and in_str:
            cur.append(ch)
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
            continue
        if not in_str:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _norm_reg(tok: str) -> str:
    t = tok.strip().lower()
    if t.startswith("%"):
        t = t[1:]
    return t


def _parse_dn(tok: str) -> int | None:
    return _DN.get(_norm_reg(tok))


def _parse_an(tok: str) -> int | None:
    return _AN.get(_norm_reg(tok))


def _parse_rn(tok: str) -> tuple[int, int] | None:
    """Return (da, regnum) where da=0 for Dn, da=1 for An."""
    d = _parse_dn(tok)
    if d is not None:
        return (0, d)
    a = _parse_an(tok)
    if a is not None:
        return (1, a)
    return None


def _parse_fpn(tok: str) -> int | None:
    return _FPN.get(_norm_reg(tok))


def _parse_index_spec(spec: str) -> tuple[int, int, int, int]:
    """Parse Xn[.w|.l][*scale] -> (da, reg, wl, scale_bits)."""
    s = spec.strip().lower()
    scale = 1
    if "*" in s:
        s, sc_s = s.split("*", 1)
        scale = int(sc_s.strip(), 0)
    scale_map = {1: 0, 2: 1, 4: 2, 8: 3}
    if scale not in scale_map:
        raise ValueError(f"invalid index scale *{scale} in {spec!r}")
    wl = 0  # default .W
    if "." in s:
        s, sz = s.split(".", 1)
        sz = sz.strip()
        if sz == "w":
            wl = 0
        elif sz == "l":
            wl = 1
        else:
            raise ValueError(f"invalid index size .{sz} in {spec!r}")
    rn = _parse_rn(s)
    if rn is None:
        raise ValueError(f"expected index register in {spec!r}")
    return rn[0], rn[1], wl, scale_map[scale]


def _parse_reglist(spec: str) -> int:
    """Parse MOVEM register list like d0-d3/a0-a2/d7 -> standard bitmask (d0=bit0..a7=bit15)."""
    mask = 0
    for part in spec.split("/"):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo = _parse_rn(lo_s)
            hi = _parse_rn(hi_s)
            if lo is None or hi is None:
                raise ValueError(f"bad reglist range {part!r}")
            idx_lo = lo[0] * 8 + lo[1]
            idx_hi = hi[0] * 8 + hi[1]
            if idx_lo > idx_hi:
                idx_lo, idx_hi = idx_hi, idx_lo
            for k in range(idx_lo, idx_hi + 1):
                mask |= 1 << k
        else:
            rn = _parse_rn(part)
            if rn is None:
                raise ValueError(f"bad reglist entry {part!r}")
            mask |= 1 << (rn[0] * 8 + rn[1])
    return mask


def _reverse_bits(val: int, width: int) -> int:
    out = 0
    for i in range(width):
        if (val >> i) & 1:
            out |= 1 << (width - 1 - i)
    return out


def _parse_fpreglist(spec: str) -> int:
    """Parse FMOVEM FP register list fp0-fp3/fp7 -> mask where bit 0 = FP0 .. bit 7 = FP7."""
    mask = 0
    for part in spec.split("/"):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo = _parse_fpn(lo_s)
            hi = _parse_fpn(hi_s)
            if lo is None or hi is None:
                raise ValueError(f"bad fp reglist {part!r}")
            if lo > hi:
                lo, hi = hi, lo
            for k in range(lo, hi + 1):
                mask |= 1 << k
        else:
            fp = _parse_fpn(part)
            if fp is None:
                raise ValueError(f"bad fp reglist {part!r}")
            mask |= 1 << fp
    return mask


def _is_fpreglist(spec: str) -> bool:
    parts = [p.strip() for p in spec.split("/") if p.strip()]
    if not parts:
        return False
    for p in parts:
        if "-" in p:
            a, b = p.split("-", 1)
            if _parse_fpn(a) is None or _parse_fpn(b) is None:
                return False
        else:
            if _parse_fpn(p) is None:
                return False
    return True


def _is_reglist(spec: str) -> bool:
    parts = [p.strip() for p in spec.split("/") if p.strip()]
    if not parts:
        return False
    for p in parts:
        if "-" in p:
            a, b = p.split("-", 1)
            if _parse_rn(a) is None or _parse_rn(b) is None:
                return False
        else:
            if _parse_rn(p) is None:
                return False
    return True


@dataclass
class _EA:
    mode: int
    reg: int
    ext_words: list[int]
    relocs: list[int]  # byte offsets relative to start of ext_words

    @property
    def ea6(self) -> int:
        return (self.mode << 3) | self.reg

    @property
    def ea6_dst(self) -> int:
        """MOVE destination encodes (reg:3, mode:3) in bits 11..6."""
        return (self.reg << 3) | self.mode


class _EvalError(Exception):
    pass


class M68kAssembler:
    def __init__(self) -> None:
        self._items: list[tuple[str, Any]] = []
        self._local_counters: dict[str, int] = {}

    def add_source(self, src: str) -> None:
        clean = _strip_comments(src)
        section = ".text"
        for raw_line in clean.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            # Support multiple labels on a line, including numeric local labels "1:"
            while True:
                m = re.match(r"^([A-Za-z_.$][A-Za-z0-9_.$]*|[0-9]+):\s*(.*)$", line)
                if not m:
                    break
                lbl, rest = m.group(1), m.group(2).strip()
                self._items.append(("label", (section, lbl)))
                line = rest
                if not line:
                    break
            if not line:
                continue

            if line.startswith("."):
                parts = line.split(None, 1)
                d = parts[0].lower()
                arg = parts[1].strip() if len(parts) > 1 else ""
                if d in (".text", ".rodata", ".data", ".bss"):
                    section = d
                    self._items.append(("section", section))
                elif d in (".globl", ".global", ".type", ".size", ".file", ".ident"):
                    pass
                else:
                    self._items.append(("dir", (section, d, arg)))
            else:
                self._items.append(("insn", (section, line)))

    def _preprocess_numeric_labels(
        self, items: list[tuple[str, Any]]
    ) -> tuple[list[tuple[str, Any]], dict[tuple[int, str], str]]:
        """Map GNU-style numeric local labels 1:/1f/1b to unique internal symbols."""
        defs: dict[str, list[tuple[int, str]]] = {}
        new_items: list[tuple[str, Any]] = []
        seq = 0
        for idx, (kind, payload) in enumerate(items):
            if kind == "label":
                sec, lbl = payload
                if lbl.isdigit():
                    seq += 1
                    uniq = f"__numlbl_{lbl}_{seq}"
                    defs.setdefault(lbl, []).append((idx, uniq))
                    new_items.append(("label", (sec, uniq)))
                    continue
            new_items.append((kind, payload))

        # Build lookup for each item index
        resolved_refs: dict[tuple[int, str], str] = {}
        num_ref_re = re.compile(r"\b([0-9]+)([fb])\b")
        for idx, (kind, payload) in enumerate(new_items):
            text = ""
            if kind == "insn":
                text = payload[1]
            elif kind == "dir":
                text = payload[2]
            for m in num_ref_re.finditer(text):
                num, fb = m.group(1), m.group(2)
                tok = m.group(0)
                cands = defs.get(num, [])
                target = None
                if fb == "b":
                    for def_idx, uniq in cands:
                        if def_idx < idx:
                            target = uniq
                else:
                    for def_idx, uniq in cands:
                        if def_idx > idx:
                            target = uniq
                            break
                if target is not None:
                    resolved_refs[(idx, tok)] = target
        return new_items, resolved_refs

    def _eval_expr(
        self,
        expr: str,
        syms: dict[str, int],
        cur_pc: int,
        pass_no: int,
        num_map: dict[tuple[int, str], str],
        item_idx: int,
    ) -> tuple[int, bool]:
        """Evaluate an integer/symbol expression. Returns (value, is_sym_reloc)."""
        s = expr.strip()
        if not s:
            raise _EvalError("empty expression")
        # Normalize Motorola $hex to 0xhex
        s = re.sub(r"\$([0-9A-Fa-f]+)\b", r"0x\1", s)
        # Replace local numeric label refs like 1f / 2b
        def repl_num(m: re.Match[str]) -> str:
            tok = m.group(0)
            return num_map.get((item_idx, tok), tok)
        s = re.sub(r"\b([0-9]+[fb])\b", repl_num, s)
        # Handle '.' as current PC when standalone
        sym_count = [0]
        sym_sign = [0]

        # Parse via Python AST after replacing identifiers
        ident_re = re.compile(r"\b([A-Za-z_.][A-Za-z0-9_.$]*)\b")
        tokens_map: dict[str, tuple[int, bool]] = {}

        def _is_num_lit(tok: str) -> bool:
            return tok.startswith(("0x", "0X", "0b", "0B", "0o", "0O"))

        # Check standalone '.'
        if s == ".":
            return cur_pc, True

        # Replace '.' outside identifiers/numbers carefully
        py_expr = []
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "." and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")) and (
                i + 1 == len(s) or not (s[i + 1].isalnum() or s[i + 1] == "_")
            ):
                py_expr.append("__CUR_PC__")
                i += 1
            elif ch == "'":
                # Character literal 'A'
                end = s.find("'", i + 1)
                if end == -1:
                    raise _EvalError(f"unterminated char literal in {expr!r}")
                ch_val = ast.literal_eval(s[i : end + 1])
                py_expr.append(str(ord(ch_val)))
                i = end + 1
            else:
                py_expr.append(ch)
                i += 1
        py_s = "".join(py_expr)

        # Map identifiers containing '.' or '$' to valid Python names
        id_table: dict[str, str] = {}
        def repl_id(m: re.Match[str]) -> str:
            tok = m.group(0)
            if _is_num_lit(tok):
                return tok
            if tok == "__CUR_PC__":
                return tok
            key = f"__S{len(id_table)}__"
            id_table[key] = tok
            return key

        # Match identifiers that may start with '.' (like .Lfoo) or letter/_
        py_s = re.sub(r"(?<![0-9A-Za-z_.$])(?:\.[A-Za-z_][A-Za-z0-9_.$]*|[A-Za-z_][A-Za-z0-9_.$]*)", repl_id, py_s)
        tree = ast.parse(py_s, mode="eval").body

        def ev(node: ast.AST) -> tuple[int, int]:
            # returns (value, reloc_weight)
            if isinstance(node, ast.Constant) and isinstance(node.value, int):
                return int(node.value), 0
            if isinstance(node, ast.Name):
                if node.id == "__CUR_PC__":
                    return cur_pc, 1
                name = id_table[node.id]
                if name not in syms:
                    if pass_no == 0:
                        return 0, 1
                    raise _EvalError(f"undefined symbol {name!r} in {expr!r}")
                return syms[name], 1
            if isinstance(node, ast.UnaryOp):
                v, w = ev(node.operand)
                if isinstance(node.op, ast.UAdd):
                    return v, w
                if isinstance(node.op, ast.USub):
                    return -v, -w
                if isinstance(node.op, ast.Invert):
                    return ~v, 0
            if isinstance(node, ast.BinOp):
                lv, lw = ev(node.left)
                rv, rw = ev(node.right)
                if isinstance(node.op, ast.Add):
                    return lv + rv, lw + rw
                if isinstance(node.op, ast.Sub):
                    return lv - rv, lw - rw
                if isinstance(node.op, ast.Mult):
                    return lv * rv, 0
                if isinstance(node.op, (ast.FloorDiv, ast.Div)):
                    return lv // rv if rv else 0, 0
                if isinstance(node.op, ast.Mod):
                    return lv % rv if rv else 0, 0
                if isinstance(node.op, ast.LShift):
                    return lv << rv, 0
                if isinstance(node.op, ast.RShift):
                    return lv >> rv, 0
                if isinstance(node.op, ast.BitAnd):
                    return lv & rv, 0
                if isinstance(node.op, ast.BitOr):
                    return lv | rv, 0
                if isinstance(node.op, ast.BitXor):
                    return lv ^ rv, 0
            raise _EvalError(f"unsupported expression {expr!r}")

        val, weight = ev(tree)
        return val, (weight == 1)

    def _parse_ea(
        self,
        op: str,
        size: str,
        syms: dict[str, int],
        ext_pc: int,
        pass_no: int,
        num_map: dict[tuple[int, str], str],
        item_idx: int,
    ) -> _EA:
        op = op.strip()
        # 1. Immediate: #expr
        if op.startswith("#"):
            val, is_rel = self._eval_expr(op[1:], syms, ext_pc, pass_no, num_map, item_idx)
            if size == "b":
                return _EA(7, 4, [val & 0xff], [])
            if size == "w":
                return _EA(7, 4, [val & 0xffff], [])
            if size == "l":
                hi = (val >> 16) & 0xffff
                lo = val & 0xffff
                return _EA(7, 4, [hi, lo], [0] if is_rel else [])
            if size == "s":
                hi = (val >> 16) & 0xffff
                lo = val & 0xffff
                return _EA(7, 4, [hi, lo], [])
            raise ValueError(f"unsupported immediate size .{size} for {op!r}")

        # 2. Direct Dn / An
        d = _parse_dn(op)
        if d is not None:
            return _EA(0, d, [], [])
        a = _parse_an(op)
        if a is not None:
            return _EA(1, a, [], [])

        # 3. Predecrement -(An)
        m = re.match(r"^-\s*\(\s*([^)]+)\s*\)$", op)
        if m:
            an = _parse_an(m.group(1))
            if an is None:
                raise ValueError(f"expected An in predecrement {op!r}")
            return _EA(4, an, [], [])

        # 4. Postincrement (An)+
        m = re.match(r"^\(\s*([^)]+)\s*\)\s*\+$", op)
        if m:
            an = _parse_an(m.group(1))
            if an is None:
                raise ValueError(f"expected An in postincrement {op!r}")
            return _EA(3, an, [], [])

        # 5. Absolute explicit (expr).w or (expr).l
        m = re.match(r"^\((.+)\)\.([wlWL])$", op)
        if m:
            val, is_rel = self._eval_expr(m.group(1), syms, ext_pc, pass_no, num_map, item_idx)
            if m.group(2).lower() == "w":
                return _EA(7, 0, [val & 0xffff], [])
            return _EA(7, 1, [(val >> 16) & 0xffff, val & 0xffff], [0] if is_rel else [])

        # 6. 68020 Memory Indirect: ([bd,An,Xn],od) or ([bd,An],Xn,od)
        if op.startswith("([") and op.endswith(")"):
            return self._parse_ea_memind(op, syms, ext_pc, pass_no, num_map, item_idx)

        # 7. Parenthesized forms: (An), (d,An), (d,PC), (d,An,Xn), (d,PC,Xn), or d(An), d(PC), d(An,Xn), d(PC,Xn)
        m = re.match(r"^(.*)\(\s*([^()]+)\s*\)$", op)
        if m:
            prefix = m.group(1).strip()
            inner = [x.strip() for x in m.group(2).split(",")]
            if not prefix and len(inner) == 1:
                an = _parse_an(inner[0])
                if an is not None:
                    return _EA(2, an, [], [])
                # Could be (expr) absolute long? Only if not An
                if _norm_reg(inner[0]) == "pc":
                    return _EA(7, 2, [0], [])
            # Normalize prefix(inner...) -> [prefix, *inner]
            if prefix:
                parts = [prefix] + inner
            else:
                parts = inner

            if len(parts) == 2:
                disp_s, base_s = parts
                base_l = _norm_reg(base_s)
                if base_l == "pc":
                    val, is_rel = self._eval_expr(disp_s, syms, ext_pc, pass_no, num_map, item_idx)
                    disp = (val - ext_pc) if is_rel else val
                    if pass_no > 0 and not (-32768 <= disp <= 32767):
                        raise ValueError(f"PC-relative disp {disp} out of 16-bit range in {op!r}")
                    return _EA(7, 2, [disp & 0xffff], [])
                an = _parse_an(base_s)
                if an is not None:
                    val, _ = self._eval_expr(disp_s, syms, ext_pc, pass_no, num_map, item_idx)
                    if -32768 <= val <= 32767:
                        return _EA(5, an, [val & 0xffff], [])
                    # 68020 full extension word with 32-bit base disp, index suppressed
                    ext = 0x0170  # full=1, BS=0, IS=1, BD=11 (long), IIS=000
                    return _EA(6, an, [ext, (val >> 16) & 0xffff, val & 0xffff], [])
                # Could be (An, Xn.W/L*scale) with 0 displacement!
                an0 = _parse_an(parts[0])
                if an0 is not None:
                    da, xreg, wl, sc = _parse_index_spec(parts[1])
                    ext = (da << 15) | (xreg << 12) | (wl << 11) | (sc << 9)
                    return _EA(6, an0, [ext], [])
                if _norm_reg(parts[0]) == "pc":
                    da, xreg, wl, sc = _parse_index_spec(parts[1])
                    ext = (da << 15) | (xreg << 12) | (wl << 11) | (sc << 9)
                    return _EA(7, 3, [ext], [])

            if len(parts) == 3:
                disp_s, base_s, idx_s = parts
                da, xreg, wl, sc = _parse_index_spec(idx_s)
                base_l = _norm_reg(base_s)
                is_pc = base_l == "pc"
                is_zpc = base_l == "zpc"
                is_zan = base_l.startswith("za") and len(base_l) == 3 and base_l[2] in "01234567"
                an = _parse_an(base_s) if not (is_pc or is_zpc or is_zan) else (int(base_l[2]) if is_zan else 0)
                val, is_rel = self._eval_expr(disp_s, syms, ext_pc, pass_no, num_map, item_idx)
                disp = (val - ext_pc) if (is_pc and is_rel) else val

                if not (is_zpc or is_zan) and -128 <= disp <= 127:
                    ext = (da << 15) | (xreg << 12) | (wl << 11) | (sc << 9) | (disp & 0xff)
                    return _EA(7 if is_pc else 6, 3 if is_pc else an, [ext], [])
                # 68020 full extension word
                bs = 1 if (is_zpc or is_zan) else 0
                if disp == 0 and not is_rel:
                    bd_sz, bd_words, bd_relocs = 1, [], []
                elif -32768 <= disp <= 32767 and not (not is_pc and is_rel):
                    bd_sz, bd_words, bd_relocs = 2, [disp & 0xffff], []
                else:
                    bd_sz = 3
                    bd_words = [(disp >> 16) & 0xffff, disp & 0xffff]
                    bd_relocs = [2] if (not is_pc and is_rel) else []
                ext = (da << 15) | (xreg << 12) | (wl << 11) | (sc << 9) | 0x0100 | (bs << 7) | (bd_sz << 4)
                return _EA(7 if (is_pc or is_zpc) else 6, 3 if (is_pc or is_zpc) else an, [ext] + bd_words, bd_relocs)

        # 8. Bare absolute address / symbol: expr.w, expr.l, or expr (defaults to abs.l)
        if op.lower().endswith(".w"):
            val, _ = self._eval_expr(op[:-2], syms, ext_pc, pass_no, num_map, item_idx)
            return _EA(7, 0, [val & 0xffff], [])
        if op.lower().endswith(".l"):
            val, is_rel = self._eval_expr(op[:-2], syms, ext_pc, pass_no, num_map, item_idx)
            return _EA(7, 1, [(val >> 16) & 0xffff, val & 0xffff], [0] if is_rel else [])

        val, is_rel = self._eval_expr(op, syms, ext_pc, pass_no, num_map, item_idx)
        return _EA(7, 1, [(val >> 16) & 0xffff, val & 0xffff], [0] if is_rel else [])

    def _parse_ea_memind(
        self,
        op: str,
        syms: dict[str, int],
        ext_pc: int,
        pass_no: int,
        num_map: dict[tuple[int, str], str],
        item_idx: int,
    ) -> _EA:
        """Parse 68020 memory indirect ([bd,An,Xn],od) or ([bd,An],Xn,od)."""
        body = op[1:-1].strip()  # inside outer (...)
        rb = body.find("]")
        if not body.startswith("[") or rb == -1:
            raise ValueError(f"malformed memory indirect EA {op!r}")
        in_part = [x.strip() for x in body[1:rb].split(",") if x.strip()]
        out_raw = body[rb + 1 :].strip()
        if out_raw.startswith(","):
            out_raw = out_raw[1:].strip()
        out_part = [x.strip() for x in out_raw.split(",") if x.strip()] if out_raw else []

        bs = 1
        is_pc = False
        an = 0
        idx_spec: tuple[int, int, int, int] | None = None
        post_indexed = False
        bd_expr: str | None = None
        od_expr: str | None = None

        # Parse inner parts: optional bd, optional base (An/PC/ZAn/ZPC), optional pre-index Xn
        for tok in in_part:
            tl = _norm_reg(tok)
            if tl == "pc":
                is_pc = True
                bs = 0
            elif tl == "zpc":
                is_pc = True
                bs = 1
            elif tl.startswith("za") and len(tl) == 3 and tl[2] in "01234567":
                an = int(tl[2])
                bs = 1
            elif _parse_an(tok) is not None and bs == 1 and not is_pc:
                an = _parse_an(tok)  # type: ignore[assignment]
                bs = 0
            else:
                try:
                    idx_spec = _parse_index_spec(tok)
                    post_indexed = False
                except ValueError:
                    bd_expr = tok

        # Parse outer parts: optional post-index Xn, optional od
        for tok in out_part:
            if idx_spec is None:
                try:
                    idx_spec = _parse_index_spec(tok)
                    post_indexed = True
                    continue
                except ValueError:
                    pass
            od_expr = tok

        ext_words: list[int] = [0]
        relocs: list[int] = []

        if bd_expr is None:
            bd_sz = 1
        else:
            bval, brel = self._eval_expr(bd_expr, syms, ext_pc, pass_no, num_map, item_idx)
            if is_pc and brel:
                bval -= ext_pc
                brel = False
            if -32768 <= bval <= 32767 and not brel:
                bd_sz = 2
                ext_words.append(bval & 0xffff)
            else:
                bd_sz = 3
                if brel:
                    relocs.append(len(ext_words) * 2)
                ext_words.extend([(bval >> 16) & 0xffff, bval & 0xffff])

        if od_expr is None:
            od_sz = 1  # null outer disp
        else:
            oval, orel = self._eval_expr(od_expr, syms, ext_pc, pass_no, num_map, item_idx)
            if -32768 <= oval <= 32767 and not orel:
                od_sz = 2
                ext_words.append(oval & 0xffff)
            else:
                od_sz = 3
                if orel:
                    relocs.append(len(ext_words) * 2)
                ext_words.extend([(oval >> 16) & 0xffff, oval & 0xffff])

        if idx_spec is None:
            da, xreg, wl, sc = 0, 0, 0, 0
            is_bit = 1
            iis = od_sz  # 1=null, 2=word, 3=long
        else:
            da, xreg, wl, sc = idx_spec
            is_bit = 0
            iis = (4 | od_sz) if post_indexed else od_sz

        ext_words[0] = (
            (da << 15) | (xreg << 12) | (wl << 11) | (sc << 9)
            | 0x0100 | (bs << 7) | (is_bit << 6) | (bd_sz << 4) | iis
        )
        return _EA(7 if is_pc else 6, 3 if is_pc else an, ext_words, relocs)

    def _encode_insn(
        self,
        line: str,
        syms: dict[str, int],
        pc: int,
        pass_no: int,
        num_map: dict[tuple[int, str], str],
        item_idx: int,
    ) -> tuple[list[int], list[int]]:
        """Encode one M68000 instruction -> (words, reloc_byte_offsets)."""
        parts = line.split(None, 1)
        raw_mn = parts[0].lower()
        ops_str = parts[1].strip() if len(parts) > 1 else ""
        ops = _split_operands(ops_str)

        if "." in raw_mn:
            mn, sz = raw_mn.split(".", 1)
        else:
            mn, sz = raw_mn, ""

        def eval_e(expr: str) -> tuple[int, bool]:
            return self._eval_expr(expr, syms, pc, pass_no, num_map, item_idx)

        def ea(op: str, esz: str = "l", ext_off: int = 2) -> _EA:
            return self._parse_ea(op, esz, syms, pc + ext_off, pass_no, num_map, item_idx)

        def emit_ea(word0: int, e: _EA) -> tuple[list[int], list[int]]:
            return [word0] + e.ext_words, [2 + r for r in e.relocs]

        # ---- Zero-operand fixed instructions ----
        fixed0 = {
            "nop": 0x4e71,
            "rts": 0x4e75,
            "rte": 0x4e73,
            "rtr": 0x4e77,
            "trapv": 0x4e76,
            "reset": 0x4e70,
            "illegal": 0x4afc,
        }
        if mn in fixed0:
            return [fixed0[mn]], []
        if mn == "fnop":
            return [0xf280, 0x0000], []

        # ---- STOP / RTD / TRAP / BKPT ----
        if mn == "stop":
            val, _ = eval_e(ops[0].lstrip("#"))
            return [0x4e72, val & 0xffff], []
        if mn == "rtd":
            val, _ = eval_e(ops[0].lstrip("#"))
            return [0x4e74, val & 0xffff], []
        if mn == "trap":
            val, _ = eval_e(ops[0].lstrip("#"))
            return [0x4e40 | (val & 0xf)], []
        if mn == "bkpt":
            val, _ = eval_e(ops[0].lstrip("#"))
            return [0x4848 | (val & 0x7)], []

        # ---- LINK / UNLK / SWAP / EXT / EXTB / EXG ----
        if mn == "unlk":
            an = _parse_an(ops[0])
            if an is None:
                raise ValueError(f"UNLK needs An: {line}")
            return [0x4e58 | an], []
        if mn == "link":
            an = _parse_an(ops[0])
            if an is None:
                raise ValueError(f"LINK needs An: {line}")
            val, _ = eval_e(ops[1].lstrip("#"))
            if sz == "l":
                return [0x4808 | an, (val >> 16) & 0xffff, val & 0xffff], []
            return [0x4e50 | an, val & 0xffff], []
        if mn == "swap":
            dn = _parse_dn(ops[0])
            if dn is None:
                raise ValueError(f"SWAP needs Dn: {line}")
            return [0x4840 | dn], []
        if mn == "ext":
            dn = _parse_dn(ops[0])
            if dn is None:
                raise ValueError(f"EXT needs Dn: {line}")
            opm = 2 if sz == "w" else 3
            return [0x4800 | (opm << 6) | dn], []
        if mn == "extb":
            dn = _parse_dn(ops[0])
            if dn is None:
                raise ValueError(f"EXTB needs Dn: {line}")
            return [0x49c0 | dn], []
        if mn == "exg":
            r1 = _parse_rn(ops[0])
            r2 = _parse_rn(ops[1])
            if r1 is None or r2 is None:
                raise ValueError(f"EXG needs registers: {line}")
            if r1[0] == 0 and r2[0] == 0:
                return [0xc140 | (r1[1] << 9) | r2[1]], []
            if r1[0] == 1 and r2[0] == 1:
                return [0xc148 | (r1[1] << 9) | r2[1]], []
            if r1[0] == 0 and r2[0] == 1:
                return [0xc188 | (r1[1] << 9) | r2[1]], []
            return [0xc188 | (r2[1] << 9) | r1[1]], []

        # ---- MOVEQ ----
        if mn == "moveq":
            val, _ = eval_e(ops[0].lstrip("#"))
            dn = _parse_dn(ops[1])
            if dn is None:
                raise ValueError(f"MOVEQ dest must be Dn: {line}")
            return [0x7000 | (dn << 9) | (val & 0xff)], []

        # ---- MOVE / MOVEA / MOVE SR/CCR/USP ----
        if mn == "move":
            s0 = _norm_reg(ops[0])
            s1 = _norm_reg(ops[1])
            if s0 == "sr":
                e = ea(ops[1], "w")
                return emit_ea(0x40c0 | e.ea6, e)
            if s0 == "ccr":
                e = ea(ops[1], "w")
                return emit_ea(0x42c0 | e.ea6, e)
            if s1 == "ccr":
                e = ea(ops[0], "w")
                return emit_ea(0x44c0 | e.ea6, e)
            if s1 == "sr":
                e = ea(ops[0], "w")
                return emit_ea(0x46c0 | e.ea6, e)
            if s0 == "usp":
                an = _parse_an(ops[1])
                if an is None:
                    raise ValueError(f"MOVE USP,An needs An: {line}")
                return [0x4e68 | an], []
            if s1 == "usp":
                an = _parse_an(ops[0])
                if an is None:
                    raise ValueError(f"MOVE An,USP needs An: {line}")
                return [0x4e60 | an], []
            esz = sz or "w"
            es = ea(ops[0], esz, ext_off=2)
            ed = ea(ops[1], esz, ext_off=2 + len(es.ext_words) * 2)
            w0 = (_SIZE_CODE_MOVE[esz] << 12) | (ed.ea6_dst << 6) | es.ea6
            words = [w0] + es.ext_words + ed.ext_words
            relocs = [2 + r for r in es.relocs] + [2 + len(es.ext_words) * 2 + r for r in ed.relocs]
            return words, relocs

        if mn == "movea":
            esz = sz or "l"
            an = _parse_an(ops[1])
            if an is None:
                raise ValueError(f"MOVEA dest must be An: {line}")
            es = ea(ops[0], esz)
            w0 = (_SIZE_CODE_MOVE[esz] << 12) | (an << 9) | (1 << 6) | es.ea6
            return emit_ea(w0, es)

        # ---- MOVEC (68010+) ----
        if mn == "movec":
            c0 = _CREGS.get(_norm_reg(ops[0]))
            c1 = _CREGS.get(_norm_reg(ops[1]))
            if c0 is not None:
                rn = _parse_rn(ops[1])
                if rn is None:
                    raise ValueError(f"MOVEC needs Rn: {line}")
                return [0x4e7a, (rn[0] << 15) | (rn[1] << 12) | c0], []
            if c1 is not None:
                rn = _parse_rn(ops[0])
                if rn is None:
                    raise ValueError(f"MOVEC needs Rn: {line}")
                return [0x4e7b, (rn[0] << 15) | (rn[1] << 12) | c1], []
            raise ValueError(f"MOVEC unknown control reg: {line}")

        # ---- MOVES (68010+) ----
        if mn == "moves":
            esz = sz or "w"
            sz_c = _SIZE_CODE_STD[esz]
            r0 = _parse_rn(ops[0])
            r1 = _parse_rn(ops[1])
            if r0 is not None:
                e = ea(ops[1], esz, ext_off=4)
                ext = (r0[0] << 15) | (r0[1] << 12) | (1 << 11)
                return [0x0e00 | (sz_c << 6) | e.ea6, ext] + e.ext_words, [4 + r for r in e.relocs]
            if r1 is not None:
                e = ea(ops[0], esz, ext_off=4)
                ext = (r1[0] << 15) | (r1[1] << 12)
                return [0x0e00 | (sz_c << 6) | e.ea6, ext] + e.ext_words, [4 + r for r in e.relocs]
            raise ValueError(f"MOVES needs Rn: {line}")

        # ---- MOVEP ----
        if mn == "movep":
            esz = sz or "w"
            d0 = _parse_dn(ops[0])
            d1 = _parse_dn(ops[1])
            if d0 is not None:
                e = ea(ops[1], esz)
                if e.mode not in (2, 5):
                    raise ValueError(f"MOVEP needs d16(An): {line}")
                disp = e.ext_words[0] if e.ext_words else 0
                opm = 6 if esz == "w" else 7
                return [0x0108 | (d0 << 9) | (opm << 6) | e.reg, disp], []
            if d1 is not None:
                e = ea(ops[0], esz)
                if e.mode not in (2, 5):
                    raise ValueError(f"MOVEP needs d16(An): {line}")
                disp = e.ext_words[0] if e.ext_words else 0
                opm = 4 if esz == "w" else 5
                return [0x0108 | (d1 << 9) | (opm << 6) | e.reg, disp], []
            raise ValueError(f"MOVEP needs Dn: {line}")

        # ---- MOVEM ----
        if mn == "movem":
            esz = sz or "l"
            sz_bit = 1 if esz == "l" else 0
            if _is_reglist(ops[0]):
                # reg -> mem
                mask = _parse_reglist(ops[0])
                e = ea(ops[1], esz, ext_off=4)
                if e.mode == 4:  # -(An) reverses bit order
                    mask = _reverse_bits(mask, 16)
                w0 = 0x4880 | (sz_bit << 6) | e.ea6
                return [w0, mask] + e.ext_words, [4 + r for r in e.relocs]
            else:
                # mem -> reg
                mask = _parse_reglist(ops[1])
                e = ea(ops[0], esz, ext_off=4)
                w0 = 0x4c80 | (sz_bit << 6) | e.ea6
                return [w0, mask] + e.ext_words, [4 + r for r in e.relocs]

        # ---- MOVE16 (68040 / 68060) ----
        if mn == "move16":
            m0p = re.match(r"^\(\s*([^)]+)\s*\)\s*\+$", ops[0])
            m1p = re.match(r"^\(\s*([^)]+)\s*\)\s*\+$", ops[1])
            m0i = re.match(r"^\(\s*([^)]+)\s*\)$", ops[0])
            m1i = re.match(r"^\(\s*([^)]+)\s*\)$", ops[1])
            if m0p and m1p:
                ax = _parse_an(m0p.group(1))
                ay = _parse_an(m1p.group(1))
                if ax is None or ay is None:
                    raise ValueError(f"MOVE16 needs An: {line}")
                return [0xf620 | ax, 0x8000 | (ay << 12)], []
            if m0p:
                ay = _parse_an(m0p.group(1))
                val, is_rel = eval_e(ops[1].rstrip(".lL"))
                return [0xf600 | ay, (val >> 16) & 0xffff, val & 0xffff], [2] if is_rel else []
            if m1p:
                ay = _parse_an(m1p.group(1))
                val, is_rel = eval_e(ops[0].rstrip(".lL"))
                return [0xf608 | ay, (val >> 16) & 0xffff, val & 0xffff], [2] if is_rel else []
            if m0i:
                ay = _parse_an(m0i.group(1))
                val, is_rel = eval_e(ops[1].rstrip(".lL"))
                return [0xf610 | ay, (val >> 16) & 0xffff, val & 0xffff], [2] if is_rel else []
            if m1i:
                ay = _parse_an(m1i.group(1))
                val, is_rel = eval_e(ops[0].rstrip(".lL"))
                return [0xf618 | ay, (val >> 16) & 0xffff, val & 0xffff], [2] if is_rel else []
            raise ValueError(f"unsupported MOVE16 form: {line}")

        # ---- LEA / PEA / JMP / JSR / NBCD / TAS / CLR / NEG / NEGX / NOT / TST ----
        if mn == "lea":
            an = _parse_an(ops[1])
            if an is None:
                raise ValueError(f"LEA dest must be An: {line}")
            e = ea(ops[0], "l")
            return emit_ea(0x41c0 | (an << 9) | e.ea6, e)
        if mn == "pea":
            e = ea(ops[0], "l")
            return emit_ea(0x4840 | e.ea6, e)
        if mn == "jmp":
            e = ea(ops[0], "l")
            return emit_ea(0x4ec0 | e.ea6, e)
        if mn == "jsr":
            e = ea(ops[0], "l")
            return emit_ea(0x4e80 | e.ea6, e)
        if mn == "nbcd":
            e = ea(ops[0], "b")
            return emit_ea(0x4800 | e.ea6, e)
        if mn == "tas":
            e = ea(ops[0], "b")
            return emit_ea(0x4ac0 | e.ea6, e)

        unary_sz = {"negx": 0x4000, "clr": 0x4200, "neg": 0x4400, "not": 0x4600, "tst": 0x4a00}
        if mn in unary_sz:
            esz = sz or "w"
            e = ea(ops[0], esz)
            return emit_ea(unary_sz[mn] | (_SIZE_CODE_STD[esz] << 6) | e.ea6, e)

        # ---- Immediate ALU: ORI / ANDI / SUBI / ADDI / EORI / CMPI ----
        imm_ops = {"ori": 0x0000, "andi": 0x0200, "subi": 0x0400, "addi": 0x0600, "eori": 0x0a00, "cmpi": 0x0c00}
        if mn in imm_ops:
            val, is_rel = eval_e(ops[0].lstrip("#"))
            dst_l = _norm_reg(ops[1])
            if dst_l == "ccr" and mn in ("ori", "andi", "eori"):
                return [imm_ops[mn] | 0x003c, val & 0xff], []
            if dst_l == "sr" and mn in ("ori", "andi", "eori"):
                return [imm_ops[mn] | 0x007c, val & 0xffff], []
            esz = sz or "w"
            if esz == "b":
                imm_words, imm_rel = [val & 0xff], []
            elif esz == "w":
                imm_words, imm_rel = [val & 0xffff], []
            else:
                imm_words, imm_rel = [(val >> 16) & 0xffff, val & 0xffff], ([2] if is_rel else [])
            e = ea(ops[1], esz, ext_off=2 + len(imm_words) * 2)
            w0 = imm_ops[mn] | (_SIZE_CODE_STD[esz] << 6) | e.ea6
            relocs = imm_rel + [2 + len(imm_words) * 2 + r for r in e.relocs]
            return [w0] + imm_words + e.ext_words, relocs

        # ---- ADDQ / SUBQ ----
        if mn in ("addq", "subq"):
            esz = sz or "w"
            val, _ = eval_e(ops[0].lstrip("#"))
            if not (1 <= val <= 8):
                raise ValueError(f"{mn.upper()} immediate {val} must be 1..8: {line}")
            q = val & 7  # 8 encodes as 0
            e = ea(ops[1], esz)
            base = 0x5000 if mn == "addq" else 0x5100
            return emit_ea(base | (q << 9) | (_SIZE_CODE_STD[esz] << 6) | e.ea6, e)

        # ---- ADDA / SUBA / CMPA ----
        if mn in ("adda", "suba", "cmpa"):
            esz = sz or "l"
            an = _parse_an(ops[1])
            if an is None:
                raise ValueError(f"{mn.upper()} dest must be An: {line}")
            opm = 3 if esz == "w" else 7
            base = {"adda": 0xd000, "suba": 0x9000, "cmpa": 0xb000}[mn]
            e = ea(ops[0], esz)
            return emit_ea(base | (an << 9) | (opm << 6) | e.ea6, e)

        # ---- ADD / SUB / AND / OR / EOR / CMP ----
        if mn in ("add", "sub", "and", "or"):
            esz = sz or "w"
            sz_c = _SIZE_CODE_STD[esz]
            base = {"add": 0xd000, "sub": 0x9000, "and": 0xc000, "or": 0x8000}[mn]
            d1 = _parse_dn(ops[1])
            d0 = _parse_dn(ops[0])
            if d1 is not None:
                # <ea>, Dn -> opmode = 0/1/2
                e = ea(ops[0], esz)
                return emit_ea(base | (d1 << 9) | (sz_c << 6) | e.ea6, e)
            if d0 is not None:
                # Dn, <ea> -> opmode = 4/5/6
                e = ea(ops[1], esz)
                return emit_ea(base | (d0 << 9) | ((sz_c + 4) << 6) | e.ea6, e)
            raise ValueError(f"{mn.upper()} requires a Dn operand (use ADDI/ADDA etc.): {line}")

        if mn == "eor":
            esz = sz or "w"
            d0 = _parse_dn(ops[0])
            if d0 is None:
                raise ValueError(f"EOR src must be Dn: {line}")
            e = ea(ops[1], esz)
            return emit_ea(0xb000 | (d0 << 9) | ((_SIZE_CODE_STD[esz] + 4) << 6) | e.ea6, e)

        if mn == "cmp":
            esz = sz or "w"
            d1 = _parse_dn(ops[1])
            if d1 is None:
                raise ValueError(f"CMP dest must be Dn (use CMPI/CMPA/CMPM): {line}")
            e = ea(ops[0], esz)
            return emit_ea(0xb000 | (d1 << 9) | (_SIZE_CODE_STD[esz] << 6) | e.ea6, e)

        if mn == "cmpm":
            esz = sz or "w"
            m0 = re.match(r"^\(\s*([^)]+)\s*\)\s*\+$", ops[0])
            m1 = re.match(r"^\(\s*([^)]+)\s*\)\s*\+$", ops[1])
            if not (m0 and m1):
                raise ValueError(f"CMPM needs (Ay)+,(Ax)+: {line}")
            ay = _parse_an(m0.group(1))
            ax = _parse_an(m1.group(1))
            if ay is None or ax is None:
                raise ValueError(f"CMPM needs An: {line}")
            return [0xb108 | (ax << 9) | (_SIZE_CODE_STD[esz] << 6) | ay], []

        # ---- ADDX / SUBX / ABCD / SBCD / PACK / UNPK ----
        if mn in ("addx", "subx", "abcd", "sbcd", "pack", "unpk"):
            d0 = _parse_dn(ops[0])
            d1 = _parse_dn(ops[1])
            if d0 is not None and d1 is not None:
                rm, ry, rx = 0, d0, d1
            else:
                m0 = re.match(r"^-\s*\(\s*([^)]+)\s*\)$", ops[0])
                m1 = re.match(r"^-\s*\(\s*([^)]+)\s*\)$", ops[1])
                if not (m0 and m1):
                    raise ValueError(f"{mn.upper()} needs Dn,Dn or -(An),-(An): {line}")
                ay = _parse_an(m0.group(1))
                ax = _parse_an(m1.group(1))
                if ay is None or ax is None:
                    raise ValueError(f"{mn.upper()} needs An: {line}")
                rm, ry, rx = 1, ay, ax
            if mn == "addx":
                esz = sz or "w"
                return [0xd100 | (rx << 9) | (_SIZE_CODE_STD[esz] << 6) | (rm << 3) | ry], []
            if mn == "subx":
                esz = sz or "w"
                return [0x9100 | (rx << 9) | (_SIZE_CODE_STD[esz] << 6) | (rm << 3) | ry], []
            if mn == "abcd":
                return [0xc100 | (rx << 9) | (rm << 3) | ry], []
            if mn == "sbcd":
                return [0x8100 | (rx << 9) | (rm << 3) | ry], []
            adj, _ = eval_e(ops[2].lstrip("#"))
            base = 0x8140 if mn == "pack" else 0x8180
            return [base | (rx << 9) | (rm << 3) | ry, adj & 0xffff], []

        # ---- MULU / MULS / DIVU / DIVS / DIVUL / DIVSL ----
        if mn in ("mulu", "muls"):
            signed = 1 if mn == "muls" else 0
            if sz == "l":
                # 68020+ 32-bit or 64-bit multiply
                e = ea(ops[0], "l", ext_off=4)
                if ":" in ops[1]:
                    dh_s, dl_s = ops[1].split(":", 1)
                    dh = _parse_dn(dh_s)
                    dl = _parse_dn(dl_s)
                    if dh is None or dl is None:
                        raise ValueError(f"MUL.L needs Dh:Dl: {line}")
                    ext = (dl << 12) | (signed << 11) | (1 << 10) | dh
                else:
                    dl = _parse_dn(ops[1])
                    if dl is None:
                        raise ValueError(f"MUL.L needs Dl: {line}")
                    ext = (dl << 12) | (signed << 11)
                return [0x4c00 | e.ea6, ext] + e.ext_words, [4 + r for r in e.relocs]
            dn = _parse_dn(ops[1])
            if dn is None:
                raise ValueError(f"{mn.upper()}.W dest must be Dn: {line}")
            e = ea(ops[0], "w")
            base = 0xc1c0 if signed else 0xc0c0
            return emit_ea(base | (dn << 9) | e.ea6, e)

        if mn in ("divu", "divs", "divul", "divsl"):
            signed = 1 if mn in ("divs", "divsl") else 0
            if sz == "l" or mn in ("divul", "divsl"):
                e = ea(ops[0], "l", ext_off=4)
                if ":" in ops[1]:
                    dr_s, dq_s = ops[1].split(":", 1)
                    dr = _parse_dn(dr_s)
                    dq = _parse_dn(dq_s)
                    if dr is None or dq is None:
                        raise ValueError(f"DIV.L needs Dr:Dq: {line}")
                    size64 = 0 if mn in ("divul", "divsl") else 1
                    ext = (dq << 12) | (signed << 11) | (size64 << 10) | dr
                else:
                    dq = _parse_dn(ops[1])
                    if dq is None:
                        raise ValueError(f"DIV.L needs Dq: {line}")
                    ext = (dq << 12) | (signed << 11) | dq
                return [0x4c40 | e.ea6, ext] + e.ext_words, [4 + r for r in e.relocs]
            dn = _parse_dn(ops[1])
            if dn is None:
                raise ValueError(f"{mn.upper()}.W dest must be Dn: {line}")
            e = ea(ops[0], "w")
            base = 0x81c0 if signed else 0x80c0
            return emit_ea(base | (dn << 9) | e.ea6, e)

        # ---- Shifts & Rotates ----
        if mn in _SHIFT_OPS:
            dr, kind = _SHIFT_OPS[mn]
            if len(ops) == 1:
                # Single-bit memory shift/rotate (word)
                e = ea(ops[0], "w")
                w0 = 0xe0c0 | (kind << 9) | (dr << 8) | e.ea6
                return emit_ea(w0, e)
            esz = sz or "w"
            dst = _parse_dn(ops[1])
            if dst is None:
                raise ValueError(f"{mn.upper()} register dest must be Dn: {line}")
            cnt_d = _parse_dn(ops[0])
            if cnt_d is not None:
                ir = 1
                cnt = cnt_d
            else:
                val, _ = eval_e(ops[0].lstrip("#"))
                if not (1 <= val <= 8):
                    raise ValueError(f"{mn.upper()} immediate count {val} must be 1..8: {line}")
                ir = 0
                cnt = val & 7
            w0 = 0xe000 | (cnt << 9) | (dr << 8) | (_SIZE_CODE_STD[esz] << 6) | (ir << 5) | (kind << 3) | dst
            return [w0], []

        # ---- Bit Operations: BTST / BCHG / BCLR / BSET ----
        if mn in _BIT_OPS:
            bop = _BIT_OPS[mn]
            d0 = _parse_dn(ops[0])
            if d0 is not None:
                e = ea(ops[1], "b")
                return emit_ea(0x0100 | (d0 << 9) | (bop << 6) | e.ea6, e)
            val, _ = eval_e(ops[0].lstrip("#"))
            e = ea(ops[1], "b", ext_off=4)
            return [0x0800 | (bop << 6) | e.ea6, val & 0xff] + e.ext_words, [4 + r for r in e.relocs]

        # ---- 68020+ Bitfield Operations: BFTST .. BFINS ----
        if mn in _BF_OPS:
            bfop = _BF_OPS[mn]
            if mn == "bfins":
                reg = _parse_dn(ops[0])
                bf_arg = ops[1]
            elif mn in ("bfextu", "bfexts", "bfffo"):
                bf_arg = ops[0]
                reg = _parse_dn(ops[1])
            else:
                bf_arg = ops[0]
                reg = 0
            if reg is None:
                raise ValueError(f"{mn.upper()} needs Dn: {line}")
            m = re.match(r"^(.+)\{\s*([^:]+)\s*:\s*([^}]+)\s*\}$", bf_arg)
            if not m:
                raise ValueError(f"{mn.upper()} needs <ea>{{offset:width}}: {line}")
            ea_s, off_s, wid_s = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
            off_d = _parse_dn(off_s)
            if off_d is not None:
                do_bit, off_f = 1, off_d
            else:
                ov, _ = eval_e(off_s.lstrip("#"))
                do_bit, off_f = 0, ov & 31
            wid_d = _parse_dn(wid_s)
            if wid_d is not None:
                dw_bit, wid_f = 1, wid_d
            else:
                wv, _ = eval_e(wid_s.lstrip("#"))
                dw_bit, wid_f = 0, wv & 31  # 32 -> 0
            e = ea(ea_s, "l", ext_off=4)
            w0 = 0xe8c0 | (bfop << 8) | e.ea6
            w1 = (reg << 12) | (do_bit << 11) | (off_f << 6) | (dw_bit << 5) | wid_f
            return [w0, w1] + e.ext_words, [4 + r for r in e.relocs]

        # ---- CAS / CAS2 / CHK / CHK2 / CMP2 ----
        if mn == "cas":
            esz = sz or "l"
            sz_c = {"b": 1, "w": 2, "l": 3}[esz]
            dc = _parse_dn(ops[0])
            du = _parse_dn(ops[1])
            if dc is None or du is None:
                raise ValueError(f"CAS needs Dc,Du,<ea>: {line}")
            e = ea(ops[2], esz, ext_off=4)
            return [0x08c0 | (sz_c << 9) | e.ea6, (du << 6) | dc] + e.ext_words, [4 + r for r in e.relocs]

        if mn == "cas2":
            esz = sz or "l"
            sz_c = {"w": 2, "l": 3}[esz]
            dc1, dc2 = (_parse_dn(x) for x in ops[0].split(":", 1))
            du1, du2 = (_parse_dn(x) for x in ops[1].split(":", 1))
            r1_s, r2_s = ops[2].split(":", 1)
            rn1 = _parse_rn(r1_s.strip().strip("()"))
            rn2 = _parse_rn(r2_s.strip().strip("()"))
            if None in (dc1, dc2, du1, du2, rn1, rn2):
                raise ValueError(f"CAS2 syntax error: {line}")
            w0 = 0x08fc | (sz_c << 9)
            w1 = (rn1[0] << 15) | (rn1[1] << 12) | (du1 << 6) | dc1  # type: ignore[index,operator]
            w2 = (rn2[0] << 15) | (rn2[1] << 12) | (du2 << 6) | dc2  # type: ignore[index,operator]
            return [w0, w1, w2], []

        if mn == "chk":
            esz = sz or "w"
            dn = _parse_dn(ops[1])
            if dn is None:
                raise ValueError(f"CHK dest must be Dn: {line}")
            e = ea(ops[0], esz)
            sz_f = 0x180 if esz == "w" else 0x100
            return emit_ea(0x4000 | (dn << 9) | sz_f | e.ea6, e)

        if mn in ("chk2", "cmp2"):
            esz = sz or "l"
            rn = _parse_rn(ops[1])
            if rn is None:
                raise ValueError(f"{mn.upper()} dest must be Rn: {line}")
            e = ea(ops[0], esz, ext_off=4)
            w0 = 0x00c0 | (_SIZE_CODE_STD[esz] << 9) | e.ea6
            w1 = (rn[0] << 15) | (rn[1] << 12) | (0x0800 if mn == "chk2" else 0x0000)
            return [w0, w1] + e.ext_words, [4 + r for r in e.relocs]

        # ---- CINV / CPUSH (68040 / 68060) ----
        if mn in ("cinvl", "cinvp", "cinva", "cpushl", "cpushp", "cpusha"):
            push = 1 if mn.startswith("cpush") else 0
            scope = {"l": 1, "p": 2, "a": 3}[mn[-1]]
            caches = {"nc": 0, "dc": 1, "ic": 2, "bc": 3}
            c = caches.get(ops[0].lower())
            if c is None:
                raise ValueError(f"{mn.upper()} unknown cache {ops[0]!r}: {line}")
            an = 0
            if scope != 3:
                m = re.match(r"^\(\s*([^)]+)\s*\)$", ops[1])
                an_v = _parse_an(m.group(1) if m else ops[1])
                if an_v is None:
                    raise ValueError(f"{mn.upper()} needs (An): {line}")
                an = an_v
            return [0xf400 | (c << 6) | (push << 5) | (scope << 3) | an], []

        # ---- Bcc / BRA / BSR ----
        if mn.startswith("b") and mn[1:] in _BCC_CODES and len(ops) == 1:
            cc = _BCC_CODES[mn[1:]]
            val, _ = eval_e(ops[0])
            disp = val - (pc + 2)
            if sz in ("s", "b"):
                if pass_no > 0 and (disp == 0 or disp == -1 or not (-128 <= disp <= 127)):
                    raise ValueError(f"short branch disp {disp} invalid in {line!r}")
                return [0x6000 | (cc << 8) | (disp & 0xff)], []
            if sz == "l":
                return [0x60ff | (cc << 8), (disp >> 16) & 0xffff, disp & 0xffff], []
            # Default .W (works on every 68000..68060 CPU)
            if pass_no > 0 and not (-32768 <= disp <= 32767):
                raise ValueError(f"word branch disp {disp} out of range in {line!r}")
            return [0x6000 | (cc << 8), disp & 0xffff], []

        # ---- DBcc / DBRA ----
        if mn.startswith("db") and mn[2:] in _DBCC_CODES:
            cc = _DBCC_CODES[mn[2:]]
            dn = _parse_dn(ops[0])
            if dn is None:
                raise ValueError(f"{mn.upper()} needs Dn, label: {line}")
            val, _ = eval_e(ops[1])
            disp = val - (pc + 2)
            if pass_no > 0 and not (-32768 <= disp <= 32767):
                raise ValueError(f"DBcc disp {disp} out of range in {line!r}")
            return [0x50c8 | (cc << 8) | dn, disp & 0xffff], []

        # ---- TRAPcc (68020+) ----
        if mn.startswith("trap") and mn[4:] in _CC_CODES:
            cc = _CC_CODES[mn[4:]]
            if not ops:
                return [0x50fc | (cc << 8)], []
            val, _ = eval_e(ops[0].lstrip("#"))
            if sz == "l":
                return [0x50fb | (cc << 8), (val >> 16) & 0xffff, val & 0xffff], []
            return [0x50fa | (cc << 8), val & 0xffff], []

        # ---- Scc ----
        if mn.startswith("s") and mn[1:] in _CC_CODES and len(ops) == 1:
            cc = _CC_CODES[mn[1:]]
            e = ea(ops[0], "b")
            return emit_ea(0x50c0 | (cc << 8) | e.ea6, e)

        # ---- Floating-Point (MC68881 / MC68882 / 68040 / 68060, Line-F CpID=1) ----
        if mn == "fmovecr":
            ccc, _ = eval_e(ops[0].lstrip("#"))
            dst = _parse_fpn(ops[1])
            if dst is None:
                raise ValueError(f"FMOVECR dest must be FPn: {line}")
            return [0xf200, 0x5c00 | (dst << 7) | (ccc & 0x7f)], []

        if mn == "fsave":
            e = ea(ops[0], "l")
            return emit_ea(0xf300 | e.ea6, e)
        if mn == "frestore":
            e = ea(ops[0], "l")
            return emit_ea(0xf340 | e.ea6, e)

        if mn == "fmovem":
            esz = sz or "x"
            if esz == "x":
                if _is_fpreglist(ops[0]):
                    # FP regs -> mem
                    mask = _parse_fpreglist(ops[0])
                    e = ea(ops[1], "x", ext_off=4)
                    if e.mode == 4:
                        # predecrement: mode=00, bit 7=FP7..bit 0=FP0 -> mask already has bit k = FPk!
                        mode_bits = 0
                    else:
                        # control alterable: mode=10, bit 7=FP0..bit 0=FP7
                        mode_bits = 2
                        mask = _reverse_bits(mask, 8)
                    w1 = 0xe000 | (mode_bits << 11) | mask
                    return [0xf200 | e.ea6, w1] + e.ext_words, [4 + r for r in e.relocs]
                else:
                    # mem -> FP regs: mode=10, bit 7=FP0..bit 0=FP7
                    mask = _reverse_bits(_parse_fpreglist(ops[1]), 8)
                    e = ea(ops[0], "x", ext_off=4)
                    w1 = 0xd000 | mask
                    return [0xf200 | e.ea6, w1] + e.ext_words, [4 + r for r in e.relocs]
            raise ValueError(f"unsupported FMOVEM.{esz}: {line}")

        if mn == "fsincos":
            # FSINCOS.<fmt> <ea>|FPm, FPc:FPs
            fpc_s, fps_s = ops[1].split(":", 1)
            fpc = _parse_fpn(fpc_s)
            fps = _parse_fpn(fps_s)
            if fpc is None or fps is None:
                raise ValueError(f"FSINCOS dest must be FPc:FPs: {line}")
            fp_src = _parse_fpn(ops[0])
            if fp_src is not None:
                return [0xf200, (fp_src << 10) | (fps << 7) | 0x30 | fpc], []
            fmt = _FP_FMT[sz or "x"]
            e = ea(ops[0], sz or "x", ext_off=4)
            return [0xf200 | e.ea6, 0x4000 | (fmt << 10) | (fps << 7) | 0x30 | fpc] + e.ext_words, [4 + r for r in e.relocs]

        if mn.startswith("fb") and mn[2:] in _FP_CONDS:
            pred = _FP_CONDS[mn[2:]]
            val, _ = eval_e(ops[0])
            disp = val - (pc + 2)
            if sz == "l":
                return [0xf2c0 | pred, (disp >> 16) & 0xffff, disp & 0xffff], []
            if pass_no > 0 and not (-32768 <= disp <= 32767):
                raise ValueError(f"FBcc.W disp {disp} out of range: {line}")
            return [0xf280 | pred, disp & 0xffff], []

        if mn.startswith("fdb") and mn[3:] in _FP_CONDS:
            pred = _FP_CONDS[mn[3:]]
            dn = _parse_dn(ops[0])
            if dn is None:
                raise ValueError(f"{mn.upper()} needs Dn, label: {line}")
            val, _ = eval_e(ops[1])
            disp = val - (pc + 4)
            return [0xf248 | dn, pred, disp & 0xffff], []

        if mn.startswith("fs") and mn[2:] in _FP_CONDS and len(ops) == 1 and mn not in _FP_OPMODES:
            pred = _FP_CONDS[mn[2:]]
            e = ea(ops[0], "b", ext_off=4)
            return [0xf240 | e.ea6, pred] + e.ext_words, [4 + r for r in e.relocs]

        if mn in _FP_OPMODES:
            opmode = _FP_OPMODES[mn]
            fp_cregs = {"fpcr": 4, "fpsr": 2, "fpiar": 1}
            if mn == "fmove":
                # System control reg moves: FMOVE.L <ea>,FPCR/FPSR/FPIAR or vice versa
                c0 = fp_cregs.get(_norm_reg(ops[0]))
                c1 = fp_cregs.get(_norm_reg(ops[1]))
                if c0 is not None:
                    e = ea(ops[1], "l", ext_off=4)
                    return [0xf200 | e.ea6, 0xa000 | (c0 << 10)] + e.ext_words, [4 + r for r in e.relocs]
                if c1 is not None:
                    e = ea(ops[0], "l", ext_off=4)
                    return [0xf200 | e.ea6, 0x8000 | (c1 << 10)] + e.ext_words, [4 + r for r in e.relocs]
                # FPn -> <ea>
                fp0 = _parse_fpn(ops[0])
                fp1 = _parse_fpn(ops[1])
                if fp0 is not None and fp1 is None:
                    fmt = _FP_FMT[sz or "x"]
                    e = ea(ops[1], sz or "x", ext_off=4)
                    return [0xf200 | e.ea6, 0x6000 | (fmt << 10) | (fp0 << 7)] + e.ext_words, [4 + r for r in e.relocs]

            if mn == "ftst":
                fp0 = _parse_fpn(ops[0])
                if fp0 is not None:
                    return [0xf200, (fp0 << 10) | opmode], []
                fmt = _FP_FMT[sz or "x"]
                e = ea(ops[0], sz or "x", ext_off=4)
                return [0xf200 | e.ea6, 0x4000 | (fmt << 10) | opmode] + e.ext_words, [4 + r for r in e.relocs]

            # Monadic FPn -> FPn shorthand (1 operand) or 2 operands
            if len(ops) == 1:
                fp = _parse_fpn(ops[0])
                if fp is None:
                    raise ValueError(f"{mn.upper()} single operand must be FPn: {line}")
                return [0xf200, (fp << 10) | (fp << 7) | opmode], []
            fp_src = _parse_fpn(ops[0])
            fp_dst = _parse_fpn(ops[1])
            if fp_dst is None:
                raise ValueError(f"{mn.upper()} dest must be FPn: {line}")
            if fp_src is not None:
                return [0xf200, (fp_src << 10) | (fp_dst << 7) | opmode], []
            fmt = _FP_FMT[sz or "x"]
            e = ea(ops[0], sz or "x", ext_off=4)
            return [0xf200 | e.ea6, 0x4000 | (fmt << 10) | (fp_dst << 7) | opmode] + e.ext_words, [4 + r for r in e.relocs]

        raise ValueError(f"unknown or malformed M68000 instruction: {line!r}")

    def assemble(self) -> Image:
        items, num_map = self._preprocess_numeric_labels(self._items)

        # Group items by section: .text, .rodata, .data, then .bss
        sec_order = [".text", ".rodata", ".data", ".bss"]
        sec_items: dict[str, list[tuple[int, str, Any]]] = {s: [] for s in sec_order}
        for idx, (kind, payload) in enumerate(items):
            if kind == "section":
                continue
            sec = payload[0]
            sec_items[sec].append((idx, kind, payload))

        syms: dict[str, int] = {}
        data = bytearray()
        relocs32: list[int] = []
        listing: list[str] = []
        bss_size = 0

        for pass_no in (0, 1):
            data = bytearray()
            relocs32 = []
            listing = []
            cur_off = 0
            bss_start = 0

            for sec in sec_order:
                if sec == ".bss":
                    if sec_items[sec] and (cur_off & 3):
                        pad = 4 - (cur_off & 3)
                        data.extend(b"\x00" * pad)
                        cur_off += pad
                    bss_start = cur_off
                elif sec in (".rodata", ".data") and sec_items[sec] and (cur_off & 3):
                    pad = 4 - (cur_off & 3)
                    data.extend(b"\x00" * pad)
                    cur_off += pad

                for idx, kind, payload in sec_items[sec]:
                    if kind == "label":
                        _, lbl = payload
                        syms[lbl] = cur_off
                        if pass_no == 1 and not lbl.startswith("__numlbl_"):
                            listing.append(f"{cur_off:08x} <{lbl}>:")
                    elif kind == "dir":
                        _, d, arg = payload
                        if d in (".align", ".p2align"):
                            n = int(arg.split(",")[0].strip(), 0)
                            al = 1 << n
                            if cur_off % al:
                                pad = al - (cur_off % al)
                                if sec != ".bss":
                                    data.extend(b"\x00" * pad)
                                cur_off += pad
                        elif d == ".balign":
                            al = int(arg.split(",")[0].strip(), 0)
                            if cur_off % al:
                                pad = al - (cur_off % al)
                                if sec != ".bss":
                                    data.extend(b"\x00" * pad)
                                cur_off += pad
                        elif d == ".org":
                            target, _ = self._eval_expr(arg, syms, cur_off, pass_no, num_map, idx)
                            if target < cur_off:
                                raise ValueError(f".org {target:#x} moves backward from {cur_off:#x}")
                            pad = target - cur_off
                            if sec != ".bss":
                                data.extend(b"\x00" * pad)
                            cur_off = target
                        elif d in (".zero", ".space", ".skip"):
                            n, _ = self._eval_expr(arg.split(",")[0], syms, cur_off, pass_no, num_map, idx)
                            if sec != ".bss":
                                data.extend(b"\x00" * n)
                            cur_off += n
                        elif d == ".byte":
                            for expr in _split_operands(arg):
                                v, _ = self._eval_expr(expr, syms, cur_off, pass_no, num_map, idx)
                                data.append(v & 0xff)
                                cur_off += 1
                        elif d in (".word", ".short", ".hword", ".2byte"):
                            for expr in _split_operands(arg):
                                v, _ = self._eval_expr(expr, syms, cur_off, pass_no, num_map, idx)
                                data.extend(struct.pack(">H", v & 0xffff))
                                cur_off += 2
                        elif d in (".long", ".int", ".4byte"):
                            for expr in _split_operands(arg):
                                v, is_rel = self._eval_expr(expr, syms, cur_off, pass_no, num_map, idx)
                                if is_rel:
                                    relocs32.append(cur_off)
                                data.extend(struct.pack(">I", v & 0xffffffff))
                                cur_off += 4
                        elif d == ".quad":
                            for expr in _split_operands(arg):
                                v, is_rel = self._eval_expr(expr, syms, cur_off, pass_no, num_map, idx)
                                if is_rel:
                                    relocs32.append(cur_off + 4)
                                data.extend(struct.pack(">Q", v & 0xffffffffffffffff))
                                cur_off += 8
                        elif d in (".ascii", ".asciz", ".string"):
                            raw = ast.literal_eval(arg)
                            b = raw.encode("latin-1") if isinstance(raw, str) else bytes(raw)
                            if d != ".ascii":
                                b += b"\x00"
                            data.extend(b)
                            cur_off += len(b)
                        elif d == ".equ" or d == ".set":
                            k, vexpr = arg.split(",", 1)
                            v, _ = self._eval_expr(vexpr, syms, cur_off, pass_no, num_map, idx)
                            syms[k.strip()] = v
                        else:
                            raise ValueError(f"unsupported directive {d} {arg}")
                    elif kind == "insn":
                        _, line = payload
                        if cur_off & 1:
                            data.append(0)
                            cur_off += 1
                        words, r_offs = self._encode_insn(line, syms, cur_off, pass_no, num_map, idx)
                        enc = b"".join(struct.pack(">H", w & 0xffff) for w in words)
                        for ro in r_offs:
                            relocs32.append(cur_off + ro)
                        if pass_no == 1:
                            hx = " ".join(f"{w:04x}" for w in words)
                            listing.append(f"{cur_off:08x}:  {hx:<24s}  {line}")
                        data.extend(enc)
                        cur_off += len(enc)

            bss_size = cur_off - bss_start

        pub_syms = {k: v for k, v in syms.items() if not k.startswith("__numlbl_")}
        return Image(data=data, bss_size=bss_size, symbols=pub_syms, relocs32=relocs32, listing=listing)
