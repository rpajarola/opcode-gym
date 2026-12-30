"""
Table-driven DEC PDP-11 (KA11 11/20 through J-11 11/94, T-11, LSI-11, K1801VM1/VM2)
assembler for opcode-gym (MIT License).

Supports:
  - Full base PDP-11 ISA (double-operand, single-operand, branches, JSR/RTS, CC ops)
  - LEIS (XOR, SOB, SXT, MARK, RTT) & EIS (MUL, DIV, ASH, ASHC)
  - MXPS (MTPS, MFPS), MFPT, SPL, MFPI/MTPI, MFPD/MTPD, CSM, TSTSET, WRTLCK
  - FIS (FADD, FSUB, FMUL, FDIV) & FP11 (CFCC, SETF/D/I/L, LDF/STF/ADDF/SUBF/MULF/DIVF/CMPF/...)
  - All 8 PDP-11 addressing modes:
      0: rN                  1: (rN) or @rN
      2: (rN)+  / #imm       3: @(rN)+ / @#addr
      4: -(rN)               5: @-(rN)
      6: expr(rN) / expr     7: @expr(rN) / @expr
  - Sections (.text, .rodata, .data, .bss), .globl, .equ, .align, .byte/.word/.long/.quad,
    .asciz/.ascii, .space, numeric local labels (1:/1f/1b), 16-bit absolute relocations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import struct


@dataclass
class Reloc:
    offset: int
    kind: str  # "ABS16"
    symbol: str
    addend: int = 0


@dataclass
class AssembledImage:
    data: bytearray
    bss_size: int
    symbols: dict[str, int]
    relocs: list[Reloc]
    base_addr: int = 0
    sections: dict[str, tuple[int, int]] = field(default_factory=dict)


REGS = {
    "r0": 0, "r1": 1, "r2": 2, "r3": 3,
    "r4": 4, "r5": 5, "r6": 6, "r7": 7,
    "sp": 6, "pc": 7,
    "%r0": 0, "%r1": 1, "%r2": 2, "%r3": 3,
    "%r4": 4, "%r5": 5, "%r6": 6, "%r7": 7,
    "%sp": 6, "%pc": 7,
}

FPREGS = {
    "ac0": 0, "ac1": 1, "ac2": 2, "ac3": 3, "ac4": 4, "ac5": 5,
    "f0": 0, "f1": 1, "f2": 2, "f3": 3, "f4": 4, "f5": 5,
    "fr0": 0, "fr1": 1, "fr2": 2, "fr3": 3, "fr4": 4, "fr5": 5,
}

ZERO_OPS: dict[str, int] = {
    "halt":  0o000000,
    "wait":  0o000001,
    "rti":   0o000002,
    "bpt":   0o000003,
    "iot":   0o000004,
    "reset": 0o000005,
    "rtt":   0o000006,
    "mfpt":  0o000007,
    "nop":   0o000240,
    "clc":   0o000241,
    "clv":   0o000242,
    "clz":   0o000244,
    "cln":   0o000250,
    "ccc":   0o000257,
    "sec":   0o000261,
    "sev":   0o000262,
    "sez":   0o000264,
    "sen":   0o000270,
    "scc":   0o000277,
    "return": 0o000207,  # rts pc
    # FP11 zero-operand
    "cfcc":  0o170000,
    "setf":  0o170001,
    "seti":  0o170002,
    "setd":  0o170011,
    "setl":  0o170012,
}

DOUBLE_OPS: dict[str, int] = {
    "mov":  0o010000, "movb": 0o110000,
    "cmp":  0o020000, "cmpb": 0o120000,
    "bit":  0o030000, "bitb": 0o130000,
    "bic":  0o040000, "bicb": 0o140000,
    "bis":  0o050000, "bisb": 0o150000,
    "add":  0o060000, "sub":  0o160000,
}

SINGLE_OPS: dict[str, int] = {
    "jmp":    0o000100,
    "swab":   0o000300,
    "clr":    0o005000, "clrb": 0o105000,
    "com":    0o005100, "comb": 0o105100,
    "inc":    0o005200, "incb": 0o105200,
    "dec":    0o005300, "decb": 0o105300,
    "neg":    0o005400, "negb": 0o105400,
    "adc":    0o005500, "adcb": 0o105500,
    "sbc":    0o005600, "sbcb": 0o105600,
    "tst":    0o005700, "tstb": 0o105700,
    "ror":    0o006000, "rorb": 0o106000,
    "rol":    0o006100, "rolb": 0o106100,
    "asr":    0o006200, "asrb": 0o106200,
    "asl":    0o006300, "aslb": 0o106300,
    "mfpi":   0o006500,
    "mtpi":   0o006600,
    "sxt":    0o006700,
    "csm":    0o007000,
    "tstset": 0o007200,
    "wrtlck": 0o007300,
    "mtps":   0o106400,
    "mfpd":   0o106500,
    "mtpd":   0o106600,
    "mfps":   0o106700,
    # FP11 single-operand
    "ldfps":  0o170100,
    "stfps":  0o170200,
    "stst":   0o170300,
    "clrf":   0o170400, "clrd": 0o170400,
    "tstf":   0o170500, "tstd": 0o170500,
    "absf":   0o170600, "absd": 0o170600,
    "negf":   0o170700, "negd": 0o170700,
}

BRANCH_OPS: dict[str, int] = {
    "br":   0o000400,
    "bne":  0o001000,
    "beq":  0o001400,
    "bge":  0o002000,
    "blt":  0o002400,
    "bgt":  0o003000,
    "ble":  0o003400,
    "bpl":  0o100000,
    "bmi":  0o100400,
    "bhi":  0o101000,
    "blos": 0o101400,
    "bvc":  0o102000,
    "bvs":  0o102400,
    "bcc":  0o103000, "bhis": 0o103000,
    "bcs":  0o103400, "blo":  0o103400,
}

# EIS src, Rn (07xRSS)
EIS_SRC_R: dict[str, int] = {
    "mul":  0o070000,
    "div":  0o071000,
    "ash":  0o072000,
    "ashc": 0o073000,
}

# FIS single-reg (0750xR)
FIS_OPS: dict[str, int] = {
    "fadd": 0o075000,
    "fsub": 0o075010,
    "fmul": 0o075020,
    "fdiv": 0o075030,
}

# FP11 src, ac (AC in 0..3)
FP11_SRC_AC: dict[str, int] = {
    "mulf": 0o171000, "muld": 0o171000,
    "modf": 0o171400, "modd": 0o171400,
    "addf": 0o172000, "addd": 0o172000,
    "ldf":  0o172400, "ldd":  0o172400,
    "subf": 0o173000, "subd": 0o173000,
    "cmpf": 0o173400, "cmpd": 0o173400,
    "divf": 0o174400, "divd": 0o174400,
    "ldexp": 0o176400,
    "ldcif": 0o177000, "ldclf": 0o177000, "ldcid": 0o177000, "ldcld": 0o177000,
    "ldcfd": 0o177400, "ldcdf": 0o177400,
}

# FP11 ac, dst (AC in 0..3)
FP11_AC_DST: dict[str, int] = {
    "stf":   0o174000, "std":   0o174000,
    "stexp": 0o175000,
    "stcfi": 0o175400, "stcfl": 0o175400, "stcdi": 0o175400, "stcdl": 0o175400,
    "stcfd": 0o176000, "stcdf": 0o176000,
}


# ---------------------------------------------------------------------------
# Expression evaluator
# ---------------------------------------------------------------------------

_EXPR_TOK = re.compile(
    r"\s*(0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|\d+[fb]|\d+|'[^']'|[A-Za-z_.$][A-Za-z0-9_.$]*|<<|>>|[+\-*/&|^~()])"
)


def _eval_expr(
    expr: str,
    symbols: dict[str, int],
    local_labels: dict[int, list[int]],
    cur_pos: int,
    equs: set[str],
) -> tuple[int, str | None, int]:
    """Evaluate expression -> (value, reloc_sym_or_None, addend)."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    s = expr.strip()
    while pos < len(s):
        m = _EXPR_TOK.match(s, pos)
        if not m:
            raise ValueError(f"bad token in expr {expr!r} at {s[pos:]!r}")
        tok = m.group(1)
        pos = m.end()
        if tok[0].isdigit():
            if tok.endswith(("f", "b")) and tok[:-1].isdigit():
                tokens.append(("LOCAL", tok))
            else:
                tokens.append(("NUM", tok))
        elif tok.startswith("'"):
            tokens.append(("NUM", str(ord(tok[1]))))
        elif tok[0].isalpha() or tok[0] in ("_", ".", "$"):
            tokens.append(("SYM", tok))
        else:
            tokens.append(("OP", tok))

    idx = 0
    reloc_syms: list[tuple[str, int]] = []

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
        if peek() == ("OP", "-"):
            take()
            return -parse_unary(-sign)
        if peek() == ("OP", "+"):
            take()
            return parse_unary(sign)
        if peek() == ("OP", "~"):
            take()
            return ~parse_unary(sign)
        return parse_primary(sign)

    def parse_primary(sign=1):
        kind, val = take()
        if kind == "NUM":
            return int(val, 0)
        if kind == "LOCAL":
            return resolve_local(val)
        if kind == "SYM":
            if val == ".":
                return cur_pos
            if val not in symbols:
                raise KeyError(f"undefined symbol {val!r} in {expr!r}")
            if val not in equs:
                reloc_syms.append((val, sign))
            return symbols[val]
        if kind == "OP" and val == "(":
            v = parse_or(sign)
            if take() != ("OP", ")"):
                raise ValueError(f"missing ')' in {expr!r}")
            return v
        raise ValueError(f"unexpected token {(kind, val)} in {expr!r}")

    val = parse_or(1)
    if idx != len(tokens):
        raise ValueError(f"trailing tokens in {expr!r}: {tokens[idx:]}")
    if len(reloc_syms) == 1 and reloc_syms[0][1] == 1:
        sym = reloc_syms[0][0]
        return val, sym, val - symbols[sym]
    return val, None, 0


# ---------------------------------------------------------------------------
# Operand parser
# ---------------------------------------------------------------------------

def _split_args(s: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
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
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [a for a in out if a != ""]


def _unescape_c_str(raw: str) -> bytes:
    assert raw.startswith('"') and raw.endswith('"')
    s = raw[1:-1]
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            c = s[i + 1]
            i += 2
            esc_map = {"n": 10, "r": 13, "t": 9, "\\": 92, '"': 34, "0": 0}
            if c in esc_map:
                out.append(esc_map[c])
            elif c == "x" and i + 2 <= len(s):
                out.append(int(s[i : i + 2], 16))
                i += 2
            else:
                out.append(ord(c))
        else:
            out.append(ord(s[i]))
            i += 1
    return bytes(out)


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
        elif ch == ";" or (ch == "/" and i + 1 < n and line[i + 1] == "/"):
            break
        elif ch == "/" and i + 1 < n and line[i + 1] == "*":
            end = line.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_reg(tok: str) -> int:
    k = tok.strip().lower()
    if k not in REGS:
        raise ValueError(f"expected PDP-11 register, got {tok!r}")
    return REGS[k]


def _parse_fpreg(tok: str, max_reg: int = 5) -> int:
    k = tok.strip().lower()
    if k not in FPREGS or FPREGS[k] > max_reg:
        raise ValueError(f"expected FP11 AC0..AC{max_reg}, got {tok!r}")
    return FPREGS[k]


_RE_PAREN_REG = re.compile(r"^\(([^()]+)\)$")
_RE_AUTOINC = re.compile(r"^\(([^()]+)\)\+$")
_RE_AUTODEC = re.compile(r"^-\(([^()]+)\)$")
_RE_INDEX = re.compile(r"^(.+)\(([^()]+)\)$")


def _parse_operand_spec(op_str: str, allow_fp_reg: bool = False) -> tuple[int, int, str | None, bool]:
    """
    Parse PDP-11 operand syntax into:
      (mode_3bit, reg_3bit, ext_expr_or_None, is_pc_rel)
    """
    s = op_str.strip()
    lo = s.lower()

    # Mode 0: direct register (or FP11 AC0..AC5)
    if lo in REGS:
        return 0, REGS[lo], None, False
    if allow_fp_reg and lo in FPREGS:
        return 0, FPREGS[lo], None, False

    # Mode 2 PC: #expr (immediate)
    if s.startswith("#"):
        return 2, 7, s[1:].strip(), False

    # Deferred prefix '@'
    deferred = False
    if s.startswith("@"):
        deferred = True
        s = s[1:].strip()
        lo = s.lower()
        # Mode 3 PC: @#expr (absolute)
        if s.startswith("#"):
            return 3, 7, s[1:].strip(), False
        # Mode 1: @rN
        if lo in REGS:
            return 1, REGS[lo], None, False

    # Mode 2 / 3: (rN)+ or @(rN)+
    m = _RE_AUTOINC.match(s)
    if m and m.group(1).strip().lower() in REGS:
        return (3 if deferred else 2), REGS[m.group(1).strip().lower()], None, False

    # Mode 4 / 5: -(rN) or @-(rN)
    m = _RE_AUTODEC.match(s)
    if m and m.group(1).strip().lower() in REGS:
        return (5 if deferred else 4), REGS[m.group(1).strip().lower()], None, False

    # Mode 1: (rN)  (if deferred @(rN) -> 0(rN) deferred = mode 7 with ext 0)
    m = _RE_PAREN_REG.match(s)
    if m and m.group(1).strip().lower() in REGS:
        r = REGS[m.group(1).strip().lower()]
        if deferred:
            return 7, r, "0", False
        return 1, r, None, False

    # Mode 6 / 7: expr(rN) or @expr(rN)
    m = _RE_INDEX.match(s)
    if m and m.group(2).strip().lower() in REGS:
        return (7 if deferred else 6), REGS[m.group(2).strip().lower()], m.group(1).strip(), False

    # Mode 6 / 7 PC-relative: expr or @expr
    return (7 if deferred else 6), 7, s, True


def _operand_extra_bytes(op_str: str, allow_fp_reg: bool = False) -> int:
    _, _, ext, _ = _parse_operand_spec(op_str, allow_fp_reg=allow_fp_reg)
    return 2 if ext is not None else 0


# ---------------------------------------------------------------------------
# Assembler
# ---------------------------------------------------------------------------

class PDP11Assembler:
    def __init__(self) -> None:
        self.items: list[tuple[str, str, list[str]]] = []
        self.equs: dict[str, int] = {}

    def add_source(self, src: str) -> None:
        in_block = False
        for raw_line in src.splitlines():
            line = raw_line
            if in_block:
                end = line.find("*/")
                if end < 0:
                    continue
                line = line[end + 2 :]
                in_block = False
            while "/*" in line:
                start = line.find("/*")
                end = line.find("*/", start + 2)
                if end < 0:
                    line = line[:start]
                    in_block = True
                    break
                line = line[:start] + " " + line[end + 2 :]
            line = _strip_comments(line).strip()
            if not line:
                continue

            while True:
                m = re.match(r"^([A-Za-z0-9_.$]+):(.*)$", line)
                if not m:
                    break
                lbl = m.group(1)
                self.items.append(("LABEL", lbl, []))
                line = m.group(2).strip()
                if not line:
                    break
            if not line:
                continue

            parts = line.split(None, 1)
            op = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""
            if op == ".equ" or op == ".set":
                args = _split_args(rest)
                self.items.append(("EQU", args[0], [args[1]]))
            elif op.startswith("."):
                self.items.append(("DIR", op, _split_args(rest) if rest else []))
            else:
                self.items.append(("INS", op, _split_args(rest) if rest else []))

    def _ins_size(self, mnem: str, args: list[str]) -> int:
        if mnem in ZERO_OPS:
            return 2
        if mnem in BRANCH_OPS or mnem in ("rts", "spl", "emt", "trap", "mark", "sob") or mnem in FIS_OPS:
            return 2
        if mnem == "call":
            return 2 + _operand_extra_bytes(args[0])
        if mnem in SINGLE_OPS:
            fp = mnem in ("clrf", "clrd", "tstf", "tstd", "absf", "absd", "negf", "negd")
            return 2 + _operand_extra_bytes(args[0], allow_fp_reg=fp)
        if mnem in DOUBLE_OPS:
            return 2 + _operand_extra_bytes(args[0]) + _operand_extra_bytes(args[1])
        if mnem in ("jsr", "xor"):
            return 2 + _operand_extra_bytes(args[1])
        if mnem in EIS_SRC_R:
            return 2 + _operand_extra_bytes(args[0])
        if mnem in FP11_SRC_AC:
            fp = mnem not in ("ldexp", "ldcif", "ldclf", "ldcid", "ldcld")
            return 2 + _operand_extra_bytes(args[0], allow_fp_reg=fp)
        if mnem in FP11_AC_DST:
            fp = mnem not in ("stexp", "stcfi", "stcfl", "stcdi", "stcdl")
            return 2 + _operand_extra_bytes(args[1], allow_fp_reg=fp)
        raise ValueError(f"unknown PDP-11 mnemonic {mnem!r}")

    def assemble(self, base_addr: int = 0) -> AssembledImage:
        # Bucket items by section
        sec_items: dict[str, list[tuple[str, str, list[str]]]] = {
            ".text": [], ".rodata": [], ".data": [], ".bss": [],
        }
        cur_sec = ".text"
        equs: dict[str, int] = {}
        for kind, name, args in self.items:
            if kind == "EQU":
                val, _, _ = _eval_expr(args[0], equs, {}, 0, set(equs.keys()))
                equs[name] = val
                continue
            if kind == "DIR" and name in sec_items:
                cur_sec = name
                continue
            if kind == "DIR" and name in (".globl", ".global"):
                continue
            sec_items[cur_sec].append((kind, name, args))

        # Pass 1: compute offsets & symbols
        symbols: dict[str, int] = dict(equs)
        equ_set = set(equs.keys())
        local_labels: dict[int, list[int]] = {}
        sections: dict[str, tuple[int, int]] = {}
        pos = base_addr
        data_end = base_addr

        for sec in (".text", ".rodata", ".data", ".bss"):
            if pos & 1:
                pos += 1
            sec_start = pos
            for kind, name, args in sec_items[sec]:
                if kind == "LABEL":
                    if name.isdigit():
                        local_labels.setdefault(int(name), []).append(pos)
                    else:
                        symbols[name] = pos
                elif kind == "DIR":
                    if name == ".align":
                        n = int(args[0], 0)
                        align = 1 << n
                        if pos % align:
                            pos += align - (pos % align)
                    elif name == ".balign":
                        align = int(args[0], 0)
                        if pos % align:
                            pos += align - (pos % align)
                    elif name == ".byte":
                        pos += len(args)
                    elif name in (".word", ".short", ".hword"):
                        pos += 2 * len(args)
                    elif name in (".long", ".int"):
                        pos += 4 * len(args)
                    elif name == ".quad":
                        pos += 8 * len(args)
                    elif name == ".asciz":
                        pos += len(_unescape_c_str(args[0])) + 1
                    elif name == ".ascii":
                        pos += len(_unescape_c_str(args[0]))
                    elif name in (".space", ".skip", ".zero"):
                        cnt, _, _ = _eval_expr(args[0], symbols, local_labels, pos, equ_set)
                        pos += cnt
                    else:
                        raise ValueError(f"unsupported directive {name!r}")
                elif kind == "INS":
                    if pos & 1:
                        raise ValueError(f"unaligned PDP-11 instruction {name!r} at 0x{pos:04x}")
                    pos += self._ins_size(name, args)
            sections[sec] = (sec_start, pos - sec_start)
            if sec != ".bss":
                data_end = pos

        bss_start, bss_size = sections[".bss"]
        data = bytearray(data_end - base_addr)
        relocs: list[Reloc] = []

        def emit_bytes(at: int, bs: bytes) -> None:
            off = at - base_addr
            data[off : off + len(bs)] = bs

        def emit_u16(at: int, val: int) -> None:
            struct.pack_into("<H", data, at - base_addr, val & 0xffff)

        def encode_ext(
            ext_expr: str | None,
            is_pc_rel: bool,
            ext_addr: int,
            ins_addr: int,
        ) -> int | None:
            if ext_expr is None:
                return None
            val, sym, addend = _eval_expr(ext_expr, symbols, local_labels, ins_addr, equ_set)
            if is_pc_rel:
                return (val - (ext_addr + 2)) & 0xffff
            if sym is not None:
                relocs.append(Reloc(ext_addr - base_addr, "ABS16", sym, addend))
            return val & 0xffff

        # Pass 2: emit bytes
        for sec in (".text", ".rodata", ".data"):
            pos = sections[sec][0]
            for kind, name, args in sec_items[sec]:
                if kind == "LABEL":
                    continue
                if kind == "DIR":
                    if name == ".align":
                        align = 1 << int(args[0], 0)
                        if pos % align:
                            pos += align - (pos % align)
                    elif name == ".balign":
                        align = int(args[0], 0)
                        if pos % align:
                            pos += align - (pos % align)
                    elif name == ".byte":
                        for a in args:
                            v, _, _ = _eval_expr(a, symbols, local_labels, pos, equ_set)
                            emit_bytes(pos, bytes([v & 0xff]))
                            pos += 1
                    elif name in (".word", ".short", ".hword"):
                        for a in args:
                            v, sym, add = _eval_expr(a, symbols, local_labels, pos, equ_set)
                            if sym is not None:
                                relocs.append(Reloc(pos - base_addr, "ABS16", sym, add))
                            emit_u16(pos, v)
                            pos += 2
                    elif name in (".long", ".int"):
                        for a in args:
                            v, sym, add = _eval_expr(a, symbols, local_labels, pos, equ_set)
                            if sym is not None:
                                relocs.append(Reloc(pos - base_addr, "ABS16", sym, add))
                            emit_bytes(pos, struct.pack("<I", v & 0xffffffff))
                            pos += 4
                    elif name == ".quad":
                        for a in args:
                            v, _, _ = _eval_expr(a, symbols, local_labels, pos, equ_set)
                            emit_bytes(pos, struct.pack("<Q", v & 0xffffffffffffffff))
                            pos += 8
                    elif name == ".asciz":
                        bs = _unescape_c_str(args[0]) + b"\x00"
                        emit_bytes(pos, bs)
                        pos += len(bs)
                    elif name == ".ascii":
                        bs = _unescape_c_str(args[0])
                        emit_bytes(pos, bs)
                        pos += len(bs)
                    elif name in (".space", ".skip", ".zero"):
                        cnt, _, _ = _eval_expr(args[0], symbols, local_labels, pos, equ_set)
                        pos += cnt
                    continue

                # Instruction emission
                ins_addr = pos
                words: list[int] = []

                if name in ZERO_OPS:
                    words.append(ZERO_OPS[name])
                elif name == "rts":
                    words.append(0o000200 | _parse_reg(args[0]))
                elif name == "spl":
                    v, _, _ = _eval_expr(args[0], symbols, local_labels, ins_addr, equ_set)
                    if not (0 <= v <= 7):
                        raise ValueError(f"spl priority out of range: {v}")
                    words.append(0o000230 | v)
                elif name in ("emt", "trap"):
                    base = 0o104000 if name == "emt" else 0o104400
                    v = 0
                    if args:
                        v, _, _ = _eval_expr(args[0], symbols, local_labels, ins_addr, equ_set)
                    words.append(base | (v & 0xff))
                elif name == "mark":
                    v, _, _ = _eval_expr(args[0], symbols, local_labels, ins_addr, equ_set)
                    if not (0 <= v <= 63):
                        raise ValueError(f"mark arg out of range: {v}")
                    words.append(0o006400 | v)
                elif name in FIS_OPS:
                    words.append(FIS_OPS[name] | _parse_reg(args[0]))
                elif name in BRANCH_OPS:
                    tgt, _, _ = _eval_expr(args[0], symbols, local_labels, ins_addr, equ_set)
                    diff = tgt - (ins_addr + 2)
                    if diff & 1:
                        raise ValueError(f"branch to odd address 0x{tgt:04x}")
                    off = diff >> 1
                    if off < -128 or off > 127:
                        raise ValueError(
                            f"PDP-11 branch {name} {args[0]} out of range ({off} words at 0x{ins_addr:04x})"
                        )
                    words.append(BRANCH_OPS[name] | (off & 0xff))
                elif name == "sob":
                    reg = _parse_reg(args[0])
                    tgt, _, _ = _eval_expr(args[1], symbols, local_labels, ins_addr, equ_set)
                    diff = (ins_addr + 2) - tgt
                    if diff & 1 or diff < 0 or (diff >> 1) > 63:
                        raise ValueError(f"sob {args[0]}, {args[1]} out of range (diff={diff})")
                    words.append(0o077000 | (reg << 6) | ((diff >> 1) & 0o77))
                elif name == "call":
                    m, r, ext, pcrel = _parse_operand_spec(args[0])
                    words.append(0o004700 | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                elif name in SINGLE_OPS:
                    fp = name in ("clrf", "clrd", "tstf", "tstd", "absf", "absd", "negf", "negd")
                    m, r, ext, pcrel = _parse_operand_spec(args[0], allow_fp_reg=fp)
                    words.append(SINGLE_OPS[name] | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                elif name in DOUBLE_OPS:
                    ms, rs, exts, pcrels = _parse_operand_spec(args[0])
                    md, rd, extd, pcreld = _parse_operand_spec(args[1])
                    words.append(DOUBLE_OPS[name] | (ms << 9) | (rs << 6) | (md << 3) | rd)
                    ext_pos = ins_addr + 2
                    ws = encode_ext(exts, pcrels, ext_pos, ins_addr)
                    if ws is not None:
                        words.append(ws)
                        ext_pos += 2
                    wd = encode_ext(extd, pcreld, ext_pos, ins_addr)
                    if wd is not None:
                        words.append(wd)
                elif name in ("jsr", "xor"):
                    base = 0o004000 if name == "jsr" else 0o074000
                    reg = _parse_reg(args[0])
                    m, r, ext, pcrel = _parse_operand_spec(args[1])
                    words.append(base | (reg << 6) | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                elif name in EIS_SRC_R:
                    m, r, ext, pcrel = _parse_operand_spec(args[0])
                    reg = _parse_reg(args[1])
                    words.append(EIS_SRC_R[name] | (reg << 6) | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                elif name in FP11_SRC_AC:
                    fp = name not in ("ldexp", "ldcif", "ldclf", "ldcid", "ldcld")
                    m, r, ext, pcrel = _parse_operand_spec(args[0], allow_fp_reg=fp)
                    ac = _parse_fpreg(args[1], max_reg=3)
                    words.append(FP11_SRC_AC[name] | (ac << 6) | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                elif name in FP11_AC_DST:
                    fp = name not in ("stexp", "stcfi", "stcfl", "stcdi", "stcdl")
                    ac = _parse_fpreg(args[0], max_reg=3)
                    m, r, ext, pcrel = _parse_operand_spec(args[1], allow_fp_reg=fp)
                    words.append(FP11_AC_DST[name] | (ac << 6) | (m << 3) | r)
                    w = encode_ext(ext, pcrel, ins_addr + 2, ins_addr)
                    if w is not None:
                        words.append(w)
                else:
                    raise ValueError(f"unhandled PDP-11 instruction {name!r}")

                for w in words:
                    emit_u16(pos, w)
                    pos += 2

        return AssembledImage(
            data=data,
            bss_size=bss_size,
            symbols=symbols,
            relocs=relocs,
            base_addr=base_addr,
            sections=sections,
        )
