"""
NS32000 (NS32016 / NS32032 / NS32332 / NS32532 + NS32081 / NS32381)
test suite generator for opcode-gym (MIT License).

Covers:
  - Base NS32000 integer ALU (.b/.w/.d + upper-byte preservation + C/F flags)
  - Multiply/divide: MULi, MEIi (2i unsigned), DIVi/MODi (flooring toward -inf),
    QUOi/REMi (truncating toward 0), DEIi (2i/i unsigned)
  - Packed BCD: ADDPi, SUBPi (.b/.w/.d + C flag)
  - Compare & all 14 Bcond / Scondi conditions (signed N, unsigned L, Z/C/F)
  - Logic & shifts: AND/OR/BIC/XOR/COM/NOT(boolean LSB), ASH/LSH/ROT (+/- counts)
  - Bit ops: TBIT, SBIT/SBITI, CBIT/CBITI, IBIT (reg & mem incl. negative offset),
    FFS, CVTP
  - Bit-fields: EXTi/EXTSi, INSi/INSSi (reg & cross-byte memory)
  - Strings & blocks: MOVSi/MOVST, CMPSi/CMPST, SKPSi/SKPST (B/U/W/T), MOVMi, CMPMi
  - Addressing modes & arrays: scaled indexing [rN:b/w/d/q], memory-relative, TOS,
    ADDR, CHECKi [upper, lower], INDEXi
  - Control flow & modules: ACBi, CASEi, ENTER/EXIT, SAVE/RESTORE, ADJSPi,
    LPRi/SPRi, BICPSRB/BISPSRB, CXPD/RXP
  - IEEE-754 FPU (NS32081 / NS32381): ADD/SUB/MUL/DIV/NEG/ABS/MOV/CMP (F & L),
    MOVFL/MOVLF/MOVif/ROUNDfi/TRUNCfi/FLOORfi, LFSR/SFSR + 4 RM rounding modes
  - NS32381 extended FPU: DOTf, POLYf, LOGBf, SCALBf + odd 64-bit f1/f3/f5/f7
  - Synchronous, FPU & privileged INTBASE traps: SVC(5), DVZ(6), FLG(7), BPT(8),
    TRC(9), UND(10), CFG.F=0 UND(10), FPU SLAVE(3), User-mode ILL(4)
  - NS32532 extensions: SPRD/LPRD CFG, PSR[V] OVF(13), CINV, CFG.DE Direct-Exception
"""

from __future__ import annotations

import math
import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import MASK32, MASK64, f32_bits, f64_bits, sext
from tools.asm.ns32k import Ns32kAssembler
from tools.coverage import compute_counts, load_coverage

# Capability bits (must match rt/ns32k/rt_mame.S & rt_posix_entry.S)
CAP_NS32K_BASE = 1 << 0
CAP_NS32K_FPU = 1 << 1
CAP_NS32381 = 1 << 2
CAP_NS32532 = 1 << 3
CAP_NS32K_TRAPS = 1 << 4
CAP_NS32K_PRIV = 1 << 5

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_PRIV = 6
OG_TRAP_OTHER = 7

# PSR flag bit positions
PSR_C = 1 << 0
PSR_T = 1 << 1
PSR_L = 1 << 2
PSR_V = 1 << 4
PSR_F = 1 << 5
PSR_Z = 1 << 6
PSR_N = 1 << 7


def _enc_op(insn: str) -> int:
    """Return the first up-to-4 bytes of an NS32000 instruction (LE) as diagnostic opcode."""
    a = Ns32kAssembler()
    a.add_source(".text\n\t" + insn + "\n")
    img = a.assemble()
    raw = bytes(img.data[:4]).ljust(4, b"\x00")
    return struct.unpack("<I", raw)[0]


def _case(
    fn: str,
    cid: str,
    spec: str,
    opcode: int = 0,
    in0: int = 0,
    in1: int = 0,
    in2: int = 0,
    exp0: int = 0,
    exp_trap: int = 0,
    quirk_mask: int = 0,
    quirk_exp0: int = 0,
) -> dict:
    return {
        "fn": fn,
        "id": cid,
        "spec": spec,
        "opcode": opcode & MASK32,
        "in0": in0 & MASK64,
        "in1": in1 & MASK64,
        "in2": in2 & MASK64,
        "exp0": exp0 & MASK64,
        "exp_trap": exp_trap,
        "quirk_mask": quirk_mask & MASK64,
        "quirk_exp0": quirk_exp0 & MASK64,
    }


def _add_cf(a: int, b: int, bits: int, cin: int = 0) -> tuple[int, int]:
    """Compute (res, flags_CF) for NS32k ADDi / ADDCi."""
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    s = ua + ub + (cin & 1)
    res = s & mask
    c = 1 if s > mask else 0
    f = 1 if (((~(ua ^ ub)) & (res ^ ua)) & sign) else 0
    flags = (PSR_C if c else 0) | (PSR_F if f else 0)
    return res, flags


def _sub_cf(dst: int, src: int, bits: int, cin: int = 0) -> tuple[int, int]:
    """Compute (res, flags_CF) for NS32k SUBi / SUBCi (dst - src - cin)."""
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ud, us = dst & mask, src & mask
    diff = ud - us - (cin & 1)
    res = diff & mask
    c = 1 if diff < 0 else 0
    f = 1 if (((ud ^ us) & (res ^ ud)) & sign) else 0
    flags = (PSR_C if c else 0) | (PSR_F if f else 0)
    return res, flags


def _cmp_znl(src1: int, src2: int, bits: int) -> int:
    """Compute UPSR Z/N/L bits for NS32k CMPi src1, src2."""
    mask = (1 << bits) - 1
    u1, u2 = src1 & mask, src2 & mask
    s1, s2 = sext(u1, bits), sext(u2, bits)
    fl = 0
    if u1 == u2:
        fl |= PSR_Z
    if s1 > s2:
        fl |= PSR_N
    if u1 > u2:
        fl |= PSR_L
    return fl


def _bcd_add(src: int, dst: int, nbytes: int, cin: int = 0) -> tuple[int, int]:
    """Exact packed BCD addition with carry in/out."""
    res = 0
    c = cin & 1
    for nib in range(nbytes * 2):
        d1 = (src >> (nib * 4)) & 0xf
        d2 = (dst >> (nib * 4)) & 0xf
        tot = d1 + d2 + c
        if tot >= 10:
            tot -= 10
            c = 1
        else:
            c = 0
        res |= (tot & 0xf) << (nib * 4)
    return res, (PSR_C if c else 0)


def _bcd_sub(src: int, dst: int, nbytes: int, cin: int = 0) -> tuple[int, int]:
    """Exact packed BCD subtraction (dst - src - cin) with borrow out."""
    res = 0
    b = cin & 1
    for nib in range(nbytes * 2):
        d1 = (dst >> (nib * 4)) & 0xf
        d2 = (src >> (nib * 4)) & 0xf
        diff = d1 - d2 - b
        if diff < 0:
            diff += 10
            b = 1
        else:
            b = 0
        res |= (diff & 0xf) << (nib * 4)
    return res, (PSR_C if b else 0)


def _ns_shift(val: int, cnt: int, bits: int, kind: str) -> int:
    """Exact NS32k ASH/LSH/ROT for signed byte count cnt."""
    mask = (1 << bits) - 1
    u = val & mask
    if cnt == 0:
        return u
    if kind == "rot":
        k = cnt % bits
        return ((u << k) | (u >> (bits - k))) & mask
    if cnt > 0:
        return 0 if cnt >= bits else ((u << cnt) & mask)
    r = -cnt
    if kind == "lsh":
        return 0 if r >= bits else (u >> r)
    # ash
    sv = sext(u, bits)
    if r >= bits:
        return mask if sv < 0 else 0
    return (sv >> r) & mask


def _c_quo_rem(dst: int, src: int, bits: int) -> tuple[int, int]:
    """Truncating signed division toward 0 (QUOi/REMi)."""
    mask = (1 << bits) - 1
    a, b = sext(dst, bits), sext(src, bits)
    q = int(abs(a) // abs(b))
    if (a < 0) ^ (b < 0):
        q = -q
    r = a - q * b
    return q & mask, r & mask


def _floor_div_mod(dst: int, src: int, bits: int) -> tuple[int, int]:
    """Flooring signed division toward -inf (DIVi/MODi)."""
    mask = (1 << bits) - 1
    a, b = sext(dst, bits), sext(src, bits)
    q = a // b
    r = a - q * b
    return q & mask, r & mask


class SuiteBuilder:
    def __init__(self) -> None:
        self.thunks: dict[str, list[str]] = {}
        self.groups: list[dict] = []
        self.strings: dict[str, str] = {}
        self.all_specs: set[str] = set()
        self.all_ids: set[str] = set()

    def intern(self, s: str) -> str:
        if s not in self.strings:
            self.strings[s] = f".Ls_{len(self.strings)}"
        return self.strings[s]

    def add_thunk(self, name: str, body: list[str]) -> str:
        if name not in self.thunks:
            self.thunks[name] = body
        return name

    def add_group(self, name: str, req_caps: int, excl_caps: int, flags: int, cases: list[dict]) -> None:
        self.intern(name)
        for c in cases:
            self.intern(c["id"])
            self.intern(c["spec"])
            self.all_specs.add(c["spec"])
            self.all_ids.add(c["id"])
        self.groups.append({
            "name": name, "req_caps": req_caps, "excl_caps": excl_caps,
            "flags": flags, "cases": cases,
        })

    def emit_asm(self, cov_counts: dict[str, int]) -> str:
        lines = [
            "/* Generated by arch/ns32k/gen_suite.py (MIT License). */",
            "",
            ".text",
        ]
        for name, body in self.thunks.items():
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 2")
        arch_lbl = self.intern("ns32k")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        for gi, g in enumerate(self.groups):
            lines.append(".align 3")
            lines.append(f"og_cases_{gi}:")
            for c in g["cases"]:
                lines.append(
                    f"\t.quad 0x{c['in0']:016x}, 0x{c['in1']:016x}, "
                    f"0x{c['in2']:016x}, 0x{c['exp0']:016x}"
                )
                lines.append(
                    f"\t.quad {c['exp_trap']}, 0x{c['quirk_mask']:016x}, "
                    f"0x{c['quirk_exp0']:016x}, 0x{c['opcode']:08x}"
                )
                lines.append(
                    f"\t.long {c['fn']}, {self.strings[c['id']]}, {self.strings[c['spec']]}, 0"
                )
            lines.append("")

        lines.append(".align 3")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.long {self.strings[g['name']]}, og_cases_{gi}")
        lines.append("")

        lines.append(".align 3")
        lines.append(".globl og_ns32k_suite")
        lines.append("og_ns32k_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.long {arch_lbl}, og_groups")
        lines.append("")
        return "\n".join(lines) + "\n"


def _std_prologue(regs: str = "") -> list[str]:
    return [f"\tenter\t[{regs}], 0", "\tmovd\t8(fp), r2"]


def _std_epilogue(regs: str = "") -> list[str]:
    return [f"\texit\t[{regs}]", "\tret\t0"]


def build_ns32k_suite() -> tuple[str, dict]:
    sb = SuiteBuilder()

    # =========================================================================
    # 1. int.alu — ADDi, SUBi, ADDCi, SUBCi, ADDQi, MOVQi, NEGi, ABSi, MOVX/Z
    # =========================================================================
    alu_cases: list[dict] = []

    # 2-op ALU returning out0 = (upsr_cf << 32) | r0 (preserves upper bytes of r0 for .b/.w!)
    for mnem in ("addb", "addw", "addd", "subb", "subw", "subd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # dest (includes sentinel upper bytes!)
            "\tmovd\t8(r2), r1",        # src
            "\tlprb\tupsr, $0",
            f"\t{mnem}\tr1, r0",
            "\tsprb\tupsr, r1",
            "\tmovzbd\tr1, r1",
            "\tandd\t$0x21, r1",        # mask C|F
            "\tmovd\tr0, 24(r2)",
            "\tmovd\tr1, 28(r2)",
        ] + _std_epilogue())

    # ADDB / ADDW / ADDD (tests upper-byte preservation + C & F flags)
    for tag, dst, src in [
        ("basic",   0xaabbcc10, 0x00000025),
        ("carry",   0x123456ff, 0x00000001),
        ("ovf_pos", 0xdeadbe7f, 0x00000001),
        ("ovf_neg", 0x55667780, 0x00000080),
    ]:
        res, fl = _add_cf(dst, src, 8)
        full = (dst & 0xffffff00) | res
        alu_cases.append(_case("thk_addb", f"int.alu.add.b_{tag}", "ns32k.inst.add_sub",
                               _enc_op("addb r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | full))

    for tag, dst, src in [
        ("basic",   0xface1234, 0x00004321),
        ("carry",   0xbeef8000, 0x00008000),
        ("ovf_pos", 0xcafe7fff, 0x00000001),
    ]:
        res, fl = _add_cf(dst, src, 16)
        full = (dst & 0xffff0000) | res
        alu_cases.append(_case("thk_addw", f"int.alu.add.w_{tag}", "ns32k.inst.add_sub",
                               _enc_op("addw r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | full))

    for tag, dst, src in [
        ("basic",   0x12345678, 0x01020304),
        ("carry",   0xffffffff, 0x00000001),
        ("ovf_pos", 0x7fffffff, 0x00000001),
        ("ovf_neg", 0x80000000, 0x80000000),
    ]:
        res, fl = _add_cf(dst, src, 32)
        alu_cases.append(_case("thk_addd", f"int.alu.add.d_{tag}", "ns32k.inst.add_sub",
                               _enc_op("addd r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | res))

    # SUBB / SUBW / SUBD
    for tag, dst, src in [
        ("basic",   0xaabbcc50, 0x00000020),
        ("borrow",  0x11223300, 0x00000001),
        ("ovf",     0xdeadbe80, 0x00000001),
    ]:
        res, fl = _sub_cf(dst, src, 8)
        full = (dst & 0xffffff00) | res
        alu_cases.append(_case("thk_subb", f"int.alu.sub.b_{tag}", "ns32k.inst.add_sub",
                               _enc_op("subb r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | full))

    for tag, dst, src in [
        ("basic",   0xbeef5000, 0x00001234),
        ("ovf",     0xcafe7fff, 0x0000ffff),
    ]:
        res, fl = _sub_cf(dst, src, 16)
        full = (dst & 0xffff0000) | res
        alu_cases.append(_case("thk_subw", f"int.alu.sub.w_{tag}", "ns32k.inst.add_sub",
                               _enc_op("subw r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | full))

    for tag, dst, src in [
        ("basic",   0x10000000, 0x00000001),
        ("borrow",  0x00000000, 0x00000001),
        ("ovf_neg", 0x80000000, 0x00000001),
        ("ovf_pos", 0x7fffffff, 0xffffffff),
    ]:
        res, fl = _sub_cf(dst, src, 32)
        alu_cases.append(_case("thk_subd", f"int.alu.sub.d_{tag}", "ns32k.inst.add_sub",
                               _enc_op("subd r1, r0"), in0=dst, in1=src, exp0=(fl << 32) | res))

    # ADDCi / SUBCi (in2 = carry-in 0/1)
    for mnem in ("addcb", "addcw", "addcd", "subcb", "subcw", "subcd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",
            "\tmovd\t8(r2), r1",
            "\tlprb\tupsr, 16(r2)",     # C bit = in2 & 1
            f"\t{mnem}\tr1, r0",
            "\tsprb\tupsr, r1",
            "\tmovzbd\tr1, r1",
            "\tandd\t$0x21, r1",
            "\tmovd\tr0, 24(r2)",
            "\tmovd\tr1, 28(r2)",
        ] + _std_epilogue())

    for sz, bits, fn_a, fn_s in [("b", 8, "thk_addcb", "thk_subcb"),
                                 ("w", 16, "thk_addcw", "thk_subcw"),
                                 ("d", 32, "thk_addcd", "thk_subcd")]:
        m = (1 << bits) - 1
        r, fl = _add_cf(m, 0, bits, 1)
        alu_cases.append(_case(fn_a, f"int.alu.addc_subc.addc{sz}_cin", "ns32k.inst.add_sub",
                               _enc_op(f"addc{sz} r1, r0"), in0=m, in1=0, in2=1, exp0=(fl << 32) | r))
        r, fl = _sub_cf(0, 0, bits, 1)
        alu_cases.append(_case(fn_s, f"int.alu.addc_subc.subc{sz}_bin", "ns32k.inst.add_sub",
                               _enc_op(f"subc{sz} r1, r0"), in0=0, in1=0, in2=1, exp0=(fl << 32) | r))

    # ADDQi / MOVQi
    sb.add_thunk("thk_quick_ops", _std_prologue("r3") + [
        "\tmovqd\t-8, r0",          # 0xfffffff8
        "\taddqd\t7, r0",           # 0xffffffff
        "\taddqb\t2, r0",           # 0xffffff01 (C=1, upper bytes preserved)
        "\tsprb\tupsr, r3",
        "\tmovzbd\tr3, r3",
        "\tandd\t$0x21, r3",
        "\tmovqw\t-1, r1",          # 0x????ffff
        "\taddqw\t1, r1",           # low word = 0
        "\tmovzwd\tr1, r1",
        "\txord\tr1, r0",
        "\tmovd\tr0, 24(r2)",
        "\tmovd\tr3, 28(r2)",
    ] + _std_epilogue("r3"))
    alu_cases.append(_case("thk_quick_ops", "int.alu.quick.addq_movq", "ns32k.inst.add_sub",
                           _enc_op("addqd 7, r0"), exp0=(PSR_C << 32) | 0xffffff01))

    # NEGi / ABSi
    for mnem in ("negb", "negw", "negd", "absb", "absw", "absd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r1",
            "\tmovqd\t0, r0",
            "\tlprb\tupsr, $0",
            f"\t{mnem}\tr1, r0",
            "\tsprb\tupsr, r1",
            "\tmovzbd\tr1, r1",
            "\tandd\t$0x21, r1",
            "\tmovd\tr0, 24(r2)",
            "\tmovd\tr1, 28(r2)",
        ] + _std_epilogue())

    alu_cases.append(_case("thk_negd", "int.alu.neg_abs.negd_0", "ns32k.inst.add_sub",
                           _enc_op("negd r1, r0"), in0=0, exp0=0))
    alu_cases.append(_case("thk_negd", "int.alu.neg_abs.negd_pos", "ns32k.inst.add_sub",
                           _enc_op("negd r1, r0"), in0=42, exp0=(PSR_C << 32) | ((-42) & MASK32)))
    alu_cases.append(_case("thk_negd", "int.alu.neg_abs.negd_min", "ns32k.inst.add_sub",
                           _enc_op("negd r1, r0"), in0=0x80000000, exp0=((PSR_C | PSR_F) << 32) | 0x80000000))
    alu_cases.append(_case("thk_negb", "int.alu.neg_abs.negb_min", "ns32k.inst.add_sub",
                           _enc_op("negb r1, r0"), in0=0x80, exp0=((PSR_C | PSR_F) << 32) | 0x80))
    alu_cases.append(_case("thk_absd", "int.alu.neg_abs.absd_neg", "ns32k.inst.add_sub",
                           _enc_op("absd r1, r0"), in0=(-12345) & MASK32, exp0=12345))
    alu_cases.append(_case("thk_absd", "int.alu.neg_abs.absd_min", "ns32k.inst.add_sub",
                           _enc_op("absd r1, r0"), in0=0x80000000, exp0=(PSR_F << 32) | 0x80000000))
    alu_cases.append(_case("thk_absw", "int.alu.neg_abs.absw_neg", "ns32k.inst.add_sub",
                           _enc_op("absw r1, r0"), in0=0xfe00, exp0=0x0200))

    # MOVX / MOVZ
    for mnem in ("movxbw", "movxbd", "movxwd", "movzbw", "movzbd", "movzwd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r1",
            "\tmovqd\t0, r0",
            f"\t{mnem}\tr1, r0",
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    for mnem, val, exp in [
        ("movxbw", 0x80, 0x0000ff80), ("movxbd", 0x80, 0xffffff80),
        ("movxwd", 0x8001, 0xffff8001), ("movzbw", 0x80, 0x00000080),
        ("movzbd", 0xff, 0x000000ff), ("movzwd", 0xffff, 0x0000ffff),
    ]:
        alu_cases.append(_case(f"thk_{mnem}", f"int.alu.movxz.{mnem}", "ns32k.inst.add_sub",
                               _enc_op(f"{mnem} r1, r0"), in0=val, exp0=exp))

    sb.add_group("int.alu", CAP_NS32K_BASE, 0, 0, alu_cases)

    # =========================================================================
    # 2. int.muldiv — MULi, MEIi, DIVi/MODi (floor), QUOi/REMi (trunc), DEIi
    # =========================================================================
    md_cases: list[dict] = []

    for mnem in ("mulb", "mulw", "muld", "divb", "divw", "divd",
                 "modb", "modw", "modd", "quob", "quow", "quod",
                 "remb", "remw", "remd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # dest (dividend / multiplicand)
            "\tmovd\t8(r2), r1",        # src (divisor / multiplier)
            f"\t{mnem}\tr1, r0",
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    md_cases.append(_case("thk_mulb", "int.muldiv.mul.b", "ns32k.inst.muldiv",
                          _enc_op("mulb r1, r0"), in0=0x13, in1=0x07, exp0=(0x13 * 0x07) & 0xff))
    md_cases.append(_case("thk_mulw", "int.muldiv.mul.w", "ns32k.inst.muldiv",
                          _enc_op("mulw r1, r0"), in0=0x1234, in1=0x0011, exp0=(0x1234 * 0x0011) & 0xffff))
    md_cases.append(_case("thk_muld", "int.muldiv.mul.d", "ns32k.inst.muldiv",
                          _enc_op("muld r1, r0"), in0=0x12345678, in1=0x9abcdef1,
                          exp0=(0x12345678 * 0x9abcdef1) & MASK32))

    # MEIi (r0:r1 = unsigned src * r0)
    for mnem, bits in (("meib", 8), ("meiw", 16), ("meid", 32)):
        sb.add_thunk(f"thk_{mnem}", _std_prologue("r3") + [
            "\tmovd\t0(r2), r0",
            "\tmovqd\t0, r1",
            "\tmovd\t8(r2), r3",
            f"\t{mnem}\tr3, r0",
            "\tmovd\tr0, 24(r2)",       # low half in r0
            "\tmovd\tr1, 28(r2)",       # high half in r1
        ] + _std_epilogue("r3"))

    md_cases.append(_case("thk_meib", "int.muldiv.mei.b", "ns32k.inst.muldiv",
                          _enc_op("meib r3, r0"), in0=0xff, in1=0xff, exp0=(0xfe << 32) | 0x01))
    md_cases.append(_case("thk_meiw", "int.muldiv.mei.w", "ns32k.inst.muldiv",
                          _enc_op("meiw r3, r0"), in0=0xffff, in1=0x1234,
                          exp0=(((0xffff * 0x1234) >> 16) << 32) | ((0xffff * 0x1234) & 0xffff)))
    p64 = 0xdeadbeef * 0xcafebabe
    md_cases.append(_case("thk_meid", "int.muldiv.mei.d", "ns32k.inst.muldiv",
                          _enc_op("meid r3, r0"), in0=0xdeadbeef, in1=0xcafebabe, exp0=p64))

    # DIVi / MODi (FLOORING toward -inf!) vs QUOi / REMi (TRUNCATING toward 0!)
    for tag, a, b in [
        ("pp",  7,  3),
        ("np", -7,  3),     # div=-3, mod=+2 vs quo=-2, rem=-1!
        ("pn",  7, -3),     # div=-3, mod=-2 vs quo=-2, rem=+1!
        ("nn", -7, -3),     # div=+2, mod=-1 vs quo=+2, rem=-1!
        ("exact", -12, 3),
    ]:
        dq, dm = _floor_div_mod(a, b, 32)
        qq, qr = _c_quo_rem(a, b, 32)
        md_cases.append(_case("thk_divd", f"int.muldiv.div_mod.divd_{tag}", "ns32k.behav.div_floor_vs_trunc",
                              _enc_op("divd r1, r0"), in0=a & MASK32, in1=b & MASK32, exp0=dq))
        md_cases.append(_case("thk_modd", f"int.muldiv.div_mod.modd_{tag}", "ns32k.behav.div_floor_vs_trunc",
                              _enc_op("modd r1, r0"), in0=a & MASK32, in1=b & MASK32, exp0=dm))
        md_cases.append(_case("thk_quod", f"int.muldiv.quo_rem.quod_{tag}", "ns32k.behav.div_floor_vs_trunc",
                              _enc_op("quod r1, r0"), in0=a & MASK32, in1=b & MASK32, exp0=qq))
        md_cases.append(_case("thk_remd", f"int.muldiv.quo_rem.remd_{tag}", "ns32k.behav.div_floor_vs_trunc",
                              _enc_op("remd r1, r0"), in0=a & MASK32, in1=b & MASK32, exp0=qr))

    # Also test .b and .w DIV/MOD/QUO/REM
    for sz, bits in (("b", 8), ("w", 16)):
        dq, dm = _floor_div_mod(-7, 3, bits)
        qq, qr = _c_quo_rem(-7, 3, bits)
        m = (1 << bits) - 1
        md_cases.append(_case(f"thk_div{sz}", f"int.muldiv.div_mod.div{sz}_np", "ns32k.inst.muldiv",
                              _enc_op(f"div{sz} r1, r0"), in0=(-7) & m, in1=3, exp0=dq))
        md_cases.append(_case(f"thk_mod{sz}", f"int.muldiv.div_mod.mod{sz}_np", "ns32k.inst.muldiv",
                              _enc_op(f"mod{sz} r1, r0"), in0=(-7) & m, in1=3, exp0=dm))
        md_cases.append(_case(f"thk_quo{sz}", f"int.muldiv.quo_rem.quo{sz}_np", "ns32k.inst.muldiv",
                              _enc_op(f"quo{sz} r1, r0"), in0=(-7) & m, in1=3, exp0=qq))
        md_cases.append(_case(f"thk_rem{sz}", f"int.muldiv.quo_rem.rem{sz}_np", "ns32k.inst.muldiv",
                              _enc_op(f"rem{sz} r1, r0"), in0=(-7) & m, in1=3, exp0=qr))

    # DEIi (unsigned 2i / i -> r0=rem, r1=quo!)
    for mnem in ("deib", "deiw", "deid"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue("r3") + [
            "\tmovd\t0(r2), r0",        # dividend low
            "\tmovd\t4(r2), r1",        # dividend high
            "\tmovd\t8(r2), r3",        # divisor
            f"\t{mnem}\tr3, r0",
            "\tmovd\tr0, 24(r2)",       # rem in r0 (out0.lo)
            "\tmovd\tr1, 28(r2)",       # quo in r1 (out0.hi)
        ] + _std_epilogue("r3"))

    # DEIB: (hi=0x05, lo=0x39) = 0x0539 (1337) / 0x10 (16) -> quo=0x53 (83), rem=0x09 (9)
    md_cases.append(_case("thk_deib", "int.muldiv.dei.b", "ns32k.inst.muldiv",
                          _enc_op("deib r3, r0"), in0=(0x05 << 32) | 0x39, in1=0x10,
                          exp0=(0x53 << 32) | 0x09))
    # DEIW: 0x00012345 / 0x0100 -> quo=0x0123, rem=0x0045
    md_cases.append(_case("thk_deiw", "int.muldiv.dei.w", "ns32k.inst.muldiv",
                          _enc_op("deiw r3, r0"), in0=(0x0001 << 32) | 0x2345, in1=0x0100,
                          exp0=(0x0123 << 32) | 0x0045))
    # DEID: 0x00000001_00000007 / 0x00010000 -> quo=0x00010000, rem=7
    md_cases.append(_case("thk_deid", "int.muldiv.dei.d", "ns32k.inst.muldiv",
                          _enc_op("deid r3, r0"), in0=0x0000000100000007, in1=0x00010000,
                          exp0=(0x00010000 << 32) | 7))

    sb.add_group("int.muldiv", CAP_NS32K_BASE, 0, 0, md_cases)

    # =========================================================================
    # 3. int.bcd — ADDPi, SUBPi (.b/.w/.d + PSR[C])
    # =========================================================================
    bcd_cases: list[dict] = []
    for mnem in ("addpb", "addpw", "addpd", "subpb", "subpw", "subpd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # dest
            "\tmovd\t8(r2), r1",        # src
            "\tlprb\tupsr, 16(r2)",     # C in
            f"\t{mnem}\tr1, r0",
            "\tsprb\tupsr, r1",
            "\tmovzbd\tr1, r1",
            "\tandd\t$0x21, r1",        # C|F (F is cleared by ADDPi/SUBPi)
            "\tmovd\tr0, 24(r2)",
            "\tmovd\tr1, 28(r2)",
        ] + _std_epilogue())

    for tag, dst, src, cin in [
        ("b_noc", 0x25, 0x37, 0),
        ("b_car", 0x99, 0x01, 0),
        ("b_cin", 0x45, 0x54, 1),
    ]:
        r, fl = _bcd_add(src, dst, 1, cin)
        bcd_cases.append(_case("thk_addpb", f"int.bcd.addp.{tag}", "ns32k.inst.bcd",
                               _enc_op("addpb r1, r0"), in0=dst, in1=src, in2=cin, exp0=(fl << 32) | r))

    r, fl = _bcd_add(0x4567, 0x5433, 2, 0)
    bcd_cases.append(_case("thk_addpw", "int.bcd.addp.w_car", "ns32k.inst.bcd",
                           _enc_op("addpw r1, r0"), in0=0x5433, in1=0x4567, in2=0, exp0=(fl << 32) | r))
    r, fl = _bcd_add(0x12345678, 0x87654321, 4, 1)
    bcd_cases.append(_case("thk_addpd", "int.bcd.addp.d_cin", "ns32k.inst.bcd",
                           _enc_op("addpd r1, r0"), in0=0x87654321, in1=0x12345678, in2=1, exp0=(fl << 32) | r))

    for tag, dst, src, cin in [
        ("b_nob", 0x50, 0x23, 0),
        ("b_bor", 0x10, 0x25, 0),
        ("b_bin", 0x00, 0x00, 1),
    ]:
        r, fl = _bcd_sub(src, dst, 1, cin)
        bcd_cases.append(_case("thk_subpb", f"int.bcd.subp.{tag}", "ns32k.inst.bcd",
                               _enc_op("subpb r1, r0"), in0=dst, in1=src, in2=cin, exp0=(fl << 32) | r))

    r, fl = _bcd_sub(0x1234, 0x5000, 2, 0)
    bcd_cases.append(_case("thk_subpw", "int.bcd.subp.w", "ns32k.inst.bcd",
                           _enc_op("subpw r1, r0"), in0=0x5000, in1=0x1234, in2=0, exp0=(fl << 32) | r))
    r, fl = _bcd_sub(0x00000001, 0x10000000, 4, 0)
    bcd_cases.append(_case("thk_subpd", "int.bcd.subp.d", "ns32k.inst.bcd",
                           _enc_op("subpd r1, r0"), in0=0x10000000, in1=0x00000001, in2=0, exp0=(fl << 32) | r))

    sb.add_group("int.bcd", CAP_NS32K_BASE, 0, 0, bcd_cases)

    # =========================================================================
    # 4. int.cmp — CMPi, CMPQi, all 14 Bcond & Scondi
    # =========================================================================
    cmp_cases: list[dict] = []
    for mnem in ("cmpb", "cmpw", "cmpd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # src1
            "\tmovd\t8(r2), r1",        # src2
            "\tlprb\tupsr, $0",
            f"\t{mnem}\tr0, r1",
            "\tsprb\tupsr, r0",
            "\tmovzbd\tr0, r0",
            "\tandd\t$0xc4, r0",        # N|Z|L
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    for tag, s1, s2 in [
        ("eq",      42, 42),
        ("sgt_ugt", 10, 5),
        ("slt_ult", 5, 10),
        ("neg_pos", 0xffffffff, 1),     # signed: -1 < 1 (N=0), unsigned: 0xffffffff > 1 (L=1)!
        ("pos_neg", 1, 0xffffffff),     # signed: 1 > -1 (N=1), unsigned: 1 < 0xffffffff (L=0)!
    ]:
        cmp_cases.append(_case("thk_cmpd", f"int.cmp.cmp.d_{tag}", "ns32k.inst.cmp_cond",
                               _enc_op("cmpd r0, r1"), in0=s1, in1=s2, exp0=_cmp_znl(s1, s2, 32)))
    cmp_cases.append(_case("thk_cmpb", "int.cmp.cmp.b_sign", "ns32k.inst.cmp_cond",
                           _enc_op("cmpb r0, r1"), in0=0x80, in1=0x7f, exp0=_cmp_znl(0x80, 0x7f, 8)))
    cmp_cases.append(_case("thk_cmpw", "int.cmp.cmp.w_sign", "ns32k.inst.cmp_cond",
                           _enc_op("cmpw r0, r1"), in0=0x7fff, in1=0x8000, exp0=_cmp_znl(0x7fff, 0x8000, 16)))

    # CMPQi
    sb.add_thunk("thk_cmpq", _std_prologue() + [
        "\tmovd\t0(r2), r0",
        "\tlprb\tupsr, $0",
        "\tcmpqd\t-5, r0",
        "\tsprb\tupsr, r0",
        "\tmovzbd\tr0, r0",
        "\tandd\t$0xc4, r0",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    cmp_cases.append(_case("thk_cmpq", "int.cmp.cmpq.eq", "ns32k.inst.cmp_cond",
                           _enc_op("cmpqd -5, r0"), in0=(-5) & MASK32, exp0=_cmp_znl(-5, -5, 32)))
    cmp_cases.append(_case("thk_cmpq", "int.cmp.cmpq.lt", "ns32k.inst.cmp_cond",
                           _enc_op("cmpqd -5, r0"), in0=1, exp0=_cmp_znl(-5, 1, 32)))

    # Test ALL 14 Bcond and ALL 14 Scondi against arbitrary UPSR bitmask in0!
    cond_order = ["eq", "ne", "cs", "cc", "hi", "ls", "gt", "le", "fs", "fc", "lo", "hs", "lt", "ge"]
    bcond_body = _std_prologue("r3") + [
        "\tmovqd\t0, r0",
        "\tmovd\t0(r2), r3",
    ]
    for i, cc in enumerate(cond_order):
        bcond_body.extend([
            "\tlprb\tupsr, r3",
            f"\tb{cc}\t1f",
            "\tbr\t2f",
            f"1:\tsbitd\t${i}, r0",
            "2:",
        ])
    bcond_body += ["\tmovd\tr0, 24(r2)", "\tmovqd\t0, 28(r2)"] + _std_epilogue("r3")
    sb.add_thunk("thk_bcond_all", bcond_body)

    scond_body = _std_prologue("r3") + [
        "\tmovqd\t0, r0",
        "\tmovd\t0(r2), r3",
    ]
    for i, cc in enumerate(cond_order):
        scond_body.extend([
            "\tlprb\tupsr, r3",
            f"\ts{cc}d\tr1",
            f"\tlshd\t${i}, r1",
            "\tord\tr1, r0",
        ])
    scond_body += ["\tmovd\tr0, 24(r2)", "\tmovqd\t0, 28(r2)"] + _std_epilogue("r3")
    sb.add_thunk("thk_scond_all", scond_body)

    def _cond_mask(upsr: int) -> int:
        z = bool(upsr & PSR_Z)
        c = bool(upsr & PSR_C)
        l = bool(upsr & PSR_L)
        n = bool(upsr & PSR_N)
        f = bool(upsr & PSR_F)
        vals = [
            z, not z, c, not c, l, not l, n, not n, f, not f,
            (not z and not l), (z or l), (not z and not n), (z or n),
        ]
        m = 0
        for idx, b in enumerate(vals):
            if b:
                m |= 1 << idx
        return m

    for tag, u in [
        ("zero", 0),
        ("z", PSR_Z),
        ("cf", PSR_C | PSR_F),
        ("nl", PSR_N | PSR_L),
        ("all", PSR_Z | PSR_C | PSR_L | PSR_N | PSR_F),
    ]:
        exp = _cond_mask(u)
        cmp_cases.append(_case("thk_bcond_all", f"int.cmp.bcond.{tag}", "ns32k.inst.cmp_cond",
                               _enc_op("beq *+0"), in0=u, exp0=exp))
        cmp_cases.append(_case("thk_scond_all", f"int.cmp.scond.{tag}", "ns32k.inst.cmp_cond",
                               _enc_op("seqd r1"), in0=u, exp0=exp))

    sb.add_group("int.cmp", CAP_NS32K_BASE, 0, 0, cmp_cases)

    # =========================================================================
    # 5. int.logic_shift — AND, OR, BIC, XOR, COM, NOT, ASH, LSH, ROT
    # =========================================================================
    ls_cases: list[dict] = []
    for mnem in ("andd", "ord", "bicd", "xord", "comd", "notd", "notb"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",
            "\tmovd\t8(r2), r1",
            f"\t{mnem}\tr1, r0",
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    ls_cases.append(_case("thk_andd", "int.logic.basic.and", "ns32k.inst.logic_shift",
                          _enc_op("andd r1, r0"), in0=0xf0f0aa55, in1=0x0ff0ff00, exp0=0x00f0aa00))
    ls_cases.append(_case("thk_ord", "int.logic.basic.or", "ns32k.inst.logic_shift",
                          _enc_op("ord r1, r0"), in0=0xf000aa00, in1=0x0f000055, exp0=0xff00aa55))
    ls_cases.append(_case("thk_bicd", "int.logic.basic.bic", "ns32k.inst.logic_shift",
                          _enc_op("bicd r1, r0"), in0=0xffffffff, in1=0x0f0f0f0f, exp0=0xf0f0f0f0))
    ls_cases.append(_case("thk_xord", "int.logic.basic.xor", "ns32k.inst.logic_shift",
                          _enc_op("xord r1, r0"), in0=0x12345678, in1=0xffffffff, exp0=0xedcba987))
    ls_cases.append(_case("thk_comd", "int.logic.com_not.comd", "ns32k.inst.logic_shift",
                          _enc_op("comd r1, r0"), in1=0x55aa00ff, exp0=(~0x55aa00ff) & MASK32))
    # NOTi inverts ONLY bit 0 (Boolean complement)!
    ls_cases.append(_case("thk_notd", "int.logic.com_not.notd_0", "ns32k.inst.logic_shift",
                          _enc_op("notd r1, r0"), in1=0x12345670, exp0=0x12345671))
    ls_cases.append(_case("thk_notd", "int.logic.com_not.notd_1", "ns32k.inst.logic_shift",
                          _enc_op("notd r1, r0"), in1=0x12345671, exp0=0x12345670))
    ls_cases.append(_case("thk_notb", "int.logic.com_not.notb", "ns32k.inst.logic_shift",
                          _enc_op("notb r1, r0"), in0=0xdeadbe00, in1=0xaa, exp0=0xdeadbeab))

    for mnem in ("ashb", "ashw", "ashd", "lshb", "lshw", "lshd", "rotb", "rotw", "rotd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # dest
            "\tmovb\t8(r2), r1",        # signed byte count
            f"\t{mnem}\tr1, r0",
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    for kind in ("ash", "lsh", "rot"):
        for sz, bits, val, cnts in [
            ("b", 8,  0x96, [0, 3, -3]),
            ("w", 16, 0x8123, [4, -4]),
            ("d", 32, 0x81234567, [0, 5, -5, -31, 31]),
        ]:
            for c in cnts:
                if kind == "rot" and abs(c) >= bits:
                    continue
                exp = _ns_shift(val, c, bits, kind)
                ls_cases.append(_case(f"thk_{kind}{sz}", f"int.shift.{kind}.{sz}_{c}",
                                      "ns32k.inst.logic_shift", _enc_op(f"{kind}{sz} r1, r0"),
                                      in0=val, in1=c & 0xff, exp0=exp))

    sb.add_group("int.logic_shift", CAP_NS32K_BASE, 0, 0, ls_cases)

    # =========================================================================
    # 6. int.bit — TBIT, SBIT/SBITI, CBIT/CBITI, IBIT, FFS, CVTP
    # =========================================================================
    bit_cases: list[dict] = []

    # TBIT register & memory (including negative bit offset into preceding byte!)
    sb.add_thunk("thk_tbit_reg", _std_prologue() + [
        "\tmovd\t0(r2), r0",
        "\tmovd\t8(r2), r1",
        "\tlprb\tupsr, $0",
        "\ttbitd\tr1, r0",
        "\tsfsd\tr0",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    bit_cases.append(_case("thk_tbit_reg", "int.bit.tbit.reg1", "ns32k.inst.bit",
                           _enc_op("tbitd r1, r0"), in0=0x80000010, in1=31, exp0=1))
    bit_cases.append(_case("thk_tbit_reg", "int.bit.tbit.reg0", "ns32k.inst.bit",
                           _enc_op("tbitd r1, r0"), in0=0x80000010, in1=30, exp0=0))

    sb.add_thunk("thk_tbit_mem", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",       # scratch
        "\tmovd\t0(r2), 0(r3)",
        "\tmovd\t8(r2), 4(r3)",
        "\tmovd\t16(r2), r1",       # signed bit offset from 4(r3)
        "\tlprb\tupsr, $0",
        "\ttbitd\tr1, 4(r3)",
        "\tsfsd\tr0",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    # bit -1 from 4(r3) is bit 31 of 0(r3) (MSB of byte 3)!
    bit_cases.append(_case("thk_tbit_mem", "int.bit.tbit.mem_neg1", "ns32k.inst.bit",
                           _enc_op("tbitd r1, 4(r3)"), in0=0x80000000, in1=0, in2=(-1) & MASK32, exp0=1))
    bit_cases.append(_case("thk_tbit_mem", "int.bit.tbit.mem_pos", "ns32k.inst.bit",
                           _enc_op("tbitd r1, 4(r3)"), in0=0, in1=0x00000400, in2=10, exp0=1))

    # SBIT, SBITI, CBIT, CBITI, IBIT (returns (old_F << 32) | new_val)
    for mnem in ("sbitd", "sbitid", "cbitd", "cbitid", "ibitd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue("r3") + [
            "\tmovd\t40(r2), r3",
            "\tmovd\t0(r2), 0(r3)",
            "\tmovd\t8(r2), r1",
            "\tlprb\tupsr, $0",
            f"\t{mnem}\tr1, 0(r3)",
            "\tsfsd\tr1",
            "\tmovd\t0(r3), 24(r2)",
            "\tmovd\tr1, 28(r2)",
        ] + _std_epilogue("r3"))

    bit_cases.append(_case("thk_sbitd", "int.bit.scibit.sbit", "ns32k.inst.bit",
                           _enc_op("sbitd r1, 0(r3)"), in0=0x00, in1=12, exp0=(0 << 32) | 0x1000))
    bit_cases.append(_case("thk_sbitid", "int.bit.scibit.sbiti", "ns32k.inst.bit",
                           _enc_op("sbitid r1, 0(r3)"), in0=0x1000, in1=12, exp0=(1 << 32) | 0x1000))
    bit_cases.append(_case("thk_cbitd", "int.bit.scibit.cbit", "ns32k.inst.bit",
                           _enc_op("cbitd r1, 0(r3)"), in0=0x1000, in1=12, exp0=(1 << 32) | 0x0000))
    bit_cases.append(_case("thk_cbitid", "int.bit.scibit.cbiti", "ns32k.inst.bit",
                           _enc_op("cbitid r1, 0(r3)"), in0=0x0000, in1=12, exp0=(0 << 32) | 0x0000))
    bit_cases.append(_case("thk_ibitd", "int.bit.scibit.ibit1", "ns32k.inst.bit",
                           _enc_op("ibitd r1, 0(r3)"), in0=0x0004, in1=2, exp0=(1 << 32) | 0x0000))
    bit_cases.append(_case("thk_ibitd", "int.bit.scibit.ibit0", "ns32k.inst.bit",
                           _enc_op("ibitd r1, 0(r3)"), in0=0x0000, in1=2, exp0=(0 << 32) | 0x0004))

    # FFSB / FFSW / FFSD (returns (F << 32) | found_offset)
    for mnem in ("ffsb", "ffsw", "ffsd"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tmovd\t0(r2), r0",        # base
            "\tmovzbd\t8(r2), r1",      # start offset
            "\tlprb\tupsr, $0",
            f"\t{mnem}\tr0, r1",
            "\tsfsd\tr0",
            "\tmovzbd\tr1, r1",
            "\tmovd\tr1, 24(r2)",
            "\tmovd\tr0, 28(r2)",
        ] + _std_epilogue())
    bit_cases.append(_case("thk_ffsb", "int.bit.ffs.b_hit", "ns32k.inst.bit",
                           _enc_op("ffsb r0, r1"), in0=0x40, in1=0, exp0=6))
    bit_cases.append(_case("thk_ffsw", "int.bit.ffs.w_from", "ns32k.inst.bit",
                           _enc_op("ffsw r0, r1"), in0=0x1005, in1=3, exp0=12))
    bit_cases.append(_case("thk_ffsd", "int.bit.ffs.d_hit", "ns32k.inst.bit",
                           _enc_op("ffsd r0, r1"), in0=0x80000000, in1=5, exp0=31))
    bit_cases.append(_case("thk_ffsd", "int.bit.ffs.d_miss", "ns32k.inst.bit",
                           _enc_op("ffsd r0, r1"), in0=0x0000000f, in1=4, exp0=(1 << 32) | 0))

    # CVTP: dest = EA(base) * 8 + offset
    sb.add_thunk("thk_cvtp", _std_prologue("r3") + [
        "\tmovd\t0(r2), r0",            # offset
        "\tmovd\t8(r2), r3",            # base addr
        "\tcvtp\tr0, 16(r3), r1",       # (r3 + 16) * 8 + r0
        "\tmovd\tr1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    bit_cases.append(_case("thk_cvtp", "int.bit.cvtp.pos", "ns32k.inst.bit",
                           _enc_op("cvtp r0, 16(r3), r1"), in0=5, in1=0x1000, exp0=(0x1010 * 8 + 5)))
    bit_cases.append(_case("thk_cvtp", "int.bit.cvtp.neg", "ns32k.inst.bit",
                           _enc_op("cvtp r0, 16(r3), r1"), in0=(-3) & MASK32, in1=0x1000,
                           exp0=(0x1010 * 8 - 3)))

    sb.add_group("int.bit", CAP_NS32K_BASE, 0, 0, bit_cases)

    # =========================================================================
    # 7. int.bitfield — EXTi, EXTSi, INSi, INSSi
    # =========================================================================
    bf_cases: list[dict] = []

    sb.add_thunk("thk_extd_mem", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t0(r2), 0(r3)",
        "\tmovd\t4(r2), 4(r3)",
        "\tmovd\t8(r2), r0",            # bit offset
        "\textd\tr0, 0(r3), r1, 12",    # extract 12 bits starting at bit offset r0
        "\tmovd\tr1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    # 64-bit pattern 0x11223344_aabbccdd -> extract 12 bits at bit 20 -> 0x4aa
    bf_cases.append(_case("thk_extd_mem", "int.bitfield.ext.mem_cross", "ns32k.inst.bitfield",
                          _enc_op("extd r0, 0(r3), r1, 12"),
                          in0=0x11223344aabbccdd, in1=20, exp0=(0x11223344aabbccdd >> 20) & 0xfff))
    bf_cases.append(_case("thk_extd_mem", "int.bitfield.ext.mem_hi", "ns32k.inst.bitfield",
                          _enc_op("extd r0, 0(r3), r1, 12"),
                          in0=0x11223344aabbccdd, in1=36, exp0=(0x11223344aabbccdd >> 36) & 0xfff))

    sb.add_thunk("thk_extsd_reg", _std_prologue() + [
        "\tmovd\t0(r2), r0",
        "\textsd\tr0, r1, 5, 11",
        "\tmovd\tr1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    bf_cases.append(_case("thk_extsd_reg", "int.bitfield.exts.reg", "ns32k.inst.bitfield",
                          _enc_op("extsd r0, r1, 5, 11"),
                          in0=0xdeadbeef, exp0=(0xdeadbeef >> 5) & 0x7ff))

    sb.add_thunk("thk_insd_mem", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t0(r2), 0(r3)",
        "\tmovd\t4(r2), 4(r3)",
        "\tmovd\t8(r2), r0",            # bit offset
        "\tmovd\t16(r2), r1",           # src value
        "\tinsd\tr0, r1, 0(r3), 12",
        "\tmovd\t0(r3), 24(r2)",
        "\tmovd\t4(r3), 28(r2)",
    ] + _std_epilogue("r3"))
    base64 = 0x1122334455667788
    exp_ins = (base64 & ~(0xfff << 20)) | (0xabc << 20)
    bf_cases.append(_case("thk_insd_mem", "int.bitfield.ins.mem_cross", "ns32k.inst.bitfield",
                          _enc_op("insd r0, r1, 0(r3), 12"),
                          in0=base64, in1=20, in2=0xabc, exp0=exp_ins))

    sb.add_thunk("thk_inssd_reg", _std_prologue() + [
        "\tmovd\t0(r2), r0",            # base reg
        "\tmovd\t8(r2), r1",            # src
        "\tinssd\tr1, r0, 4, 12",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    bf_cases.append(_case("thk_inssd_reg", "int.bitfield.inss.reg", "ns32k.inst.bitfield",
                          _enc_op("inssd r1, r0, 4, 12"),
                          in0=0xdeadbeef, in1=0x0321,
                          exp0=(0xdeadbeef & ~(0xfff << 4)) | (0x321 << 4)))

    sb.add_group("int.bitfield", CAP_NS32K_BASE, 0, 0, bf_cases)

    # =========================================================================
    # 8. mem.str_blk — MOVSi/MOVST, CMPSi/CMPST, SKPSi/SKPST, MOVMi, CMPMi
    # =========================================================================
    sb_cases: list[dict] = []

    # MOVSB forward, backward (B), until-match (U), while-match (W), and MOVST translate
    sb.add_thunk("thk_movsb_fwd", _std_prologue("r3, r4") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x44434241, 0(r3)",   # "ABCD"
        "\tmovd\t$0x48474645, 4(r3)",   # "EFGH"
        "\tmovqd\t0, 16(r3)", "\tmovqd\t0, 20(r3)",
        "\tmovqd\t6, r0",
        "\tmovd\tr3, r1",
        "\taddr\t16(r3), r2",
        "\tmovsb",
        "\tmovd\t8(fp), r4",
        "\tmovd\t16(r3), 24(r4)",
        "\tmovd\t20(r3), 28(r4)",
    ] + _std_epilogue("r3, r4"))
    sb_cases.append(_case("thk_movsb_fwd", "mem.str.movs.fwd", "ns32k.inst.string",
                          _enc_op("movsb"), exp0=0x0000464544434241))

    sb.add_thunk("thk_movsb_bwd", _std_prologue("r3, r4") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x04030201, 0(r3)",
        "\tmovqd\t0, 16(r3)",
        "\tmovqd\t4, r0",
        "\taddr\t3(r3), r1",            # end of src
        "\taddr\t19(r3), r2",           # end of dst
        "\tmovsb\tb",
        "\tmovd\t8(fp), r4",
        "\tmovd\t16(r3), 24(r4)",
        "\tmovd\tr0, 28(r4)",
    ] + _std_epilogue("r3, r4"))
    sb_cases.append(_case("thk_movsb_bwd", "mem.str.movs.bwd", "ns32k.inst.string",
                          _enc_op("movsb b"), exp0=0x04030201))

    sb.add_thunk("thk_movsb_until", _std_prologue("r3, r4, r5") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x00434241, 0(r3)",   # "ABC\0"
        "\tmovqd\t-1, 16(r3)",
        "\tmovqd\t4, r0",
        "\tmovd\tr3, r1",
        "\taddr\t16(r3), r2",
        "\tmovqd\t0, r4",               # stop on 0 byte (Until match)
        "\tlprb\tupsr, $0",
        "\tmovsb\tu",
        "\tsfsd\tr5",                   # F=1 because match found!
        "\tmovd\t8(fp), r3",
        "\tmovd\t40(r3), r2",
        "\tmovd\t16(r2), 24(r3)",       # first 3 bytes copied, 4th untouched (0xff)
        "\taddd\tr5, r5",
        "\tord\tr0, r5",                # pack (F<<1)|rem_r0? no: r0=1 (1 elem left)
        "\tlshd\t$8, r5",
        "\tord\tr0, r5",
        "\tmovd\tr5, 28(r3)",
    ] + _std_epilogue("r3, r4, r5"))
    # r0 remaining = 1, F = 1 -> hi = ((1*2)|1)<<8 | 1 = 0x301 -> simplify:
    sb.thunks["thk_movsb_until"] = _std_prologue("r3, r4, r5") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x00434241, 0(r3)",   # "ABC\0"
        "\tmovqd\t-1, 16(r3)",
        "\tmovqd\t4, r0",
        "\tmovd\tr3, r1",
        "\taddr\t16(r3), r2",
        "\tmovqd\t0, r4",               # match = 0
        "\tlprb\tupsr, $0",
        "\tmovsb\tu",
        "\tsfsd\tr5",
        "\tlshd\t$8, r5",
        "\tord\tr0, r5",                # hi = (F << 8) | r0
        "\tmovd\t8(fp), r3",
        "\tmovd\t40(r3), r2",
        "\tmovd\t16(r2), 24(r3)",       # 0xff434241
        "\tmovd\tr5, 28(r3)",
    ] + _std_epilogue("r3, r4, r5")
    sb_cases.append(_case("thk_movsb_until", "mem.str.movs.until", "ns32k.inst.string",
                          _enc_op("movsb u"), exp0=(0x0101 << 32) | 0xff434241))

    # MOVST translate
    sb.add_thunk("thk_movst", _std_prologue("r3, r4") + [
        "\tmovd\t40(r2), r4",
        "\tmovd\t$0x03020100, 0(r4)",   # src indices 0,1,2,3
        "\tmovd\t$0x44434241, 32(r4)",  # table: 0->'A', 1->'B', 2->'C', 3->'D'
        "\tmovqd\t0, 16(r4)",
        "\tmovqd\t4, r0",
        "\tmovd\tr4, r1",
        "\taddr\t16(r4), r2",
        "\taddr\t32(r4), r3",
        "\tmovst",
        "\tmovd\t8(fp), r3",
        "\tmovd\t16(r4), 24(r3)",
        "\tmovd\tr0, 28(r3)",
    ] + _std_epilogue("r3, r4"))
    sb_cases.append(_case("thk_movst", "mem.str.movs.trans", "ns32k.inst.string",
                          _enc_op("movst"), exp0=0x44434241))

    # CMPSB equal & mismatch
    sb.add_thunk("thk_cmpsb", _std_prologue("r3, r4") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t0(r2), 0(r3)",
        "\tmovd\t8(r2), 16(r3)",
        "\tmovqd\t4, r0",
        "\tmovd\tr3, r1",
        "\taddr\t16(r3), r2",
        "\tlprb\tupsr, $0",
        "\tcmpsb",
        "\tsprb\tupsr, r4",
        "\tmovzbd\tr4, r4",
        "\tandd\t$0xc4, r4",            # N|Z|L
        "\tmovd\t8(fp), r3",
        "\tmovd\tr0, 24(r3)",           # remaining count
        "\tmovd\tr4, 28(r3)",           # flags
    ] + _std_epilogue("r3, r4"))
    sb_cases.append(_case("thk_cmpsb", "mem.str.cmps.eq", "ns32k.inst.string",
                          _enc_op("cmpsb"), in0=0x44434241, in1=0x44434241, exp0=(PSR_Z << 32) | 0))
    # byte 2 differs: 'X'(0x58) > 'C'(0x43) -> N=1, L=1, r0=2 remaining!
    sb_cases.append(_case("thk_cmpsb", "mem.str.cmps.gt", "ns32k.inst.string",
                          _enc_op("cmpsb"), in0=0x44584241, in1=0x44434241,
                          exp0=((PSR_N | PSR_L) << 32) | 2))

    # SKPSB while-match (W): skip leading spaces
    sb.add_thunk("thk_skpsb_w", _std_prologue("r3, r4, r5") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x58202020, 0(r3)",   # "   X"
        "\tmovqd\t4, r0",
        "\tmovd\tr3, r1",
        "\tmovd\t$0x20, r4",            # skip while == ' '
        "\tlprb\tupsr, $0",
        "\tskpsb\tw",
        "\tsfsd\tr5",                   # F=1 when stopped by non-match
        "\tmovd\t8(fp), r3",
        "\tmovd\tr0, 24(r3)",           # 1 byte left ('X')
        "\tmovd\tr5, 28(r3)",           # F=1
    ] + _std_epilogue("r3, r4, r5"))
    sb_cases.append(_case("thk_skpsb_w", "mem.str.skps.while", "ns32k.inst.string",
                          _enc_op("skpsb w"), exp0=(1 << 32) | 1))

    # MOVMD & CMPMD (block instructions, 3 dwords = 12 bytes)
    sb.add_thunk("thk_movm_cmpm", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x11111111, 0(r3)",
        "\tmovd\t$0x22222222, 4(r3)",
        "\tmovd\t$0x33333333, 8(r3)",
        "\tmovqd\t0, 16(r3)", "\tmovqd\t0, 20(r3)", "\tmovqd\t0, 24(r3)",
        "\tmovmd\t0(r3), 16(r3), 3",
        "\tlprb\tupsr, $0",
        "\tcmpmd\t0(r3), 16(r3), 3",
        "\tseqd\tr0",                   # Z=1 (equal)
        "\taddqd\t1, 24(r3)",           # make block2[2] > block1[2]
        "\tcmpmd\t0(r3), 16(r3), 3",
        "\tsltd\tr1",                   # block1 < block2 -> 1
        "\taddd\tr1, r1",
        "\tord\tr1, r0",                # bits 0,1 = 3
        "\tmovd\t20(r3), 24(r2)",       # 0x22222222
        "\tmovd\tr0, 28(r2)",           # 3
    ] + _std_epilogue("r3"))
    sb_cases.append(_case("thk_movm_cmpm", "mem.blk.movm.d3", "ns32k.inst.block",
                          _enc_op("movmd 0(r3), 16(r3), 3"), exp0=(3 << 32) | 0x22222222))
    sb_cases.append(_case("thk_movm_cmpm", "mem.blk.cmpm.d3", "ns32k.inst.block",
                          _enc_op("cmpmd 0(r3), 16(r3), 3"), exp0=(3 << 32) | 0x22222222))

    sb.add_group("mem.str_blk", CAP_NS32K_BASE, 0, 0, sb_cases)

    # =========================================================================
    # 9. mem.addr_array — Addressing modes, Scaled indexing, CHECKi, INDEXi
    # =========================================================================
    aa_cases: list[dict] = []

    # Addressing modes: TOS, memory-relative disp2(disp1(fp)), ADDR
    sb.add_thunk("thk_addr_modes", [
        "\tenter\t[r3], 16",            # locals at -16(fp)..-4(fp)
        "\tmovd\t8(fp), r2",
        "\tmovd\t40(r2), r3",
        "\tmovd\t$0x12345678, 8(r3)",
        "\tmovd\tr3, -4(fp)",           # pointer stored at -4(fp)
        "\tmovd\t8(-4(fp)), r0",        # memory-relative! loads *(r3 + 8)
        "\tmovd\tr0, tos",              # push via TOS
        "\taddd\ttos, r0",              # pop via TOS and add -> 2 * 0x12345678
        "\taddr\t4(r3), r1",            # r1 = r3 + 4
        "\tsubd\tr3, r1",               # r1 = 4
        "\tmovd\tr0, 24(r2)",
        "\tmovd\tr1, 28(r2)",
        "\texit\t[r3]",
        "\tret\t0",
    ])
    aa_cases.append(_case("thk_addr_modes", "mem.addr.modes.mrel_tos_addr", "ns32k.inst.array_addr",
                          _enc_op("movd 8(-4(fp)), r0"), exp0=(4 << 32) | ((0x12345678 * 2) & MASK32)))

    # Scaled indexing: [r0:b], [r0:w], [r0:d], [r0:q]
    sb.add_thunk("thk_scaled_idx", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",
        "\tmovqd\t3, r0",
        "\taddr\t0(r3)[r0:b], r1", "\tsubd\tr3, r1",  # 3
        "\tmovd\tr1, 24(r2)",
        "\taddr\t0(r3)[r0:w], r1", "\tsubd\tr3, r1",  # 6
        "\tlshd\t$8, r1", "\tord\tr1, 24(r2)",
        "\taddr\t0(r3)[r0:d], r1", "\tsubd\tr3, r1",  # 12
        "\tlshd\t$16, r1", "\tord\tr1, 24(r2)",
        "\taddr\t0(r3)[r0:q], r1", "\tsubd\tr3, r1",  # 24
        "\tlshd\t$24, r1", "\tord\tr1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    aa_cases.append(_case("thk_scaled_idx", "mem.addr.scaled.bwdq", "ns32k.inst.array_addr",
                          _enc_op("addr 0(r3)[r0:q], r1"), exp0=0x180c0603))

    # CHECKD: bounds = [upper, lower] (upper at +0, lower at +4!)
    sb.add_thunk("thk_checkd", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",
        "\tmovd\t0(r2), 0(r3)",         # upper bound
        "\tmovd\t8(r2), 4(r3)",         # lower bound
        "\tmovd\t16(r2), r1",           # src
        "\tmovd\t$0x99999999, r0",
        "\tlprb\tupsr, $0",
        "\tcheckd\tr0, 0(r3), r1",
        "\tsfsd\tr1",                   # F=1 if out of bounds
        "\tcmpqd\t0, r1",
        "\tbeq\t1f",
        "\tmovqd\t0, r0",               # clear undefined dest when out of bounds
        "1:\tmovd\tr0, 24(r2)",
        "\tmovd\tr1, 28(r2)",
    ] + _std_epilogue("r3"))
    aa_cases.append(_case("thk_checkd", "mem.array.check.in", "ns32k.inst.array_addr",
                          _enc_op("checkd r0, 0(r3), r1"),
                          in0=100, in1=10, in2=35, exp0=(0 << 32) | 25))
    aa_cases.append(_case("thk_checkd", "mem.array.check.hi_oob", "ns32k.inst.array_addr",
                          _enc_op("checkd r0, 0(r3), r1"),
                          in0=100, in1=10, in2=101, exp0=(1 << 32) | 0))
    aa_cases.append(_case("thk_checkd", "mem.array.check.lo_oob", "ns32k.inst.array_addr",
                          _enc_op("checkd r0, 0(r3), r1"),
                          in0=100, in1=10, in2=9, exp0=(1 << 32) | 0))

    # INDEXD: accum = accum * (length + 1) + index
    sb.add_thunk("thk_indexd", _std_prologue("r3") + [
        "\tmovd\t0(r2), r0",            # accum
        "\tmovd\t8(r2), r1",            # length (dim - 1)
        "\tmovd\t16(r2), r3",           # index
        "\tindexd\tr0, r1, r3",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    aa_cases.append(_case("thk_indexd", "mem.array.index.d", "ns32k.inst.array_addr",
                          _enc_op("indexd r0, r1, r3"),
                          in0=3, in1=9, in2=7, exp0=3 * 10 + 7))

    sb.add_group("mem.addr_array", CAP_NS32K_BASE, 0, 0, aa_cases)

    # =========================================================================
    # 10. ctl.flow — ACBi, CASEi, ENTER/EXIT, SAVE/RESTORE, PSR, CXPD/RXP
    # =========================================================================
    ctl_cases: list[dict] = []

    # ACBD sum 1..10 = 55
    sb.add_thunk("thk_acbd", _std_prologue() + [
        "\tmovd\t0(r2), r1",            # N
        "\tmovqd\t0, r0",
        "1:\taddd\tr1, r0",
        "\tacbd\t-1, r1, 1b",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    ctl_cases.append(_case("thk_acbd", "ctl.flow.acb.sum10", "ns32k.inst.control",
                           _enc_op("acbd -1, r1, *+0"), in0=10, exp0=55))

    # CASEW multiway branch
    sb.add_thunk("thk_casew", _std_prologue() + [
        "\tmovd\t0(r2), r1",
        "9:\tcasew\t.Lcase_tbl(pc)[r1:w]",
        ".Lcase_tbl:",
        "\t.short .Lc0 - 9b",
        "\t.short .Lc1 - 9b",
        "\t.short .Lc2 - 9b",
        ".Lc0:\tmovd\t$111, r0; br .Lcdone",
        ".Lc1:\tmovd\t$222, r0; br .Lcdone",
        ".Lc2:\tmovd\t$333, r0",
        ".Lcdone:",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    for idx, val in ((0, 111), (1, 222), (2, 333)):
        ctl_cases.append(_case("thk_casew", f"ctl.flow.case.w_{idx}", "ns32k.inst.control",
                               _enc_op("casew r1"), in0=idx, exp0=val))

    # SAVE / RESTORE (verifies reversed register bitmask!) + ADJSP + NOP
    sb.add_thunk("thk_save_restore", _std_prologue() + [
        "\tmovd\t$0x1111, r3",
        "\tmovd\t$0x2222, r5",
        "\tmovd\t$0x3333, r7",
        "\tsave\t[r3, r5, r7]",
        "\tmovqd\t0, r3", "\tmovqd\t0, r5", "\tmovqd\t0, r7",
        "\tnop",
        "\tadjspb\t$8",
        "\tadjspb\t$-8",
        "\trestore\t[r3, r5, r7]",
        "\taddd\tr5, r3",
        "\taddd\tr7, r3",
        "\tmovd\tr3, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    ctl_cases.append(_case("thk_save_restore", "ctl.flow.frame.save_restore", "ns32k.inst.control",
                           _enc_op("save [r3, r5, r7]"), exp0=0x6666))

    # BISPSRB / BICPSRB / LPRB UPSR / SPRB UPSR
    sb.add_thunk("thk_upsr_ops", _std_prologue() + [
        "\tlprb\tupsr, $0",
        "\tbispsrb\t$0xe5",            # N|Z|F|L|C = 0xe5
        "\tsprb\tupsr, r0",
        "\tmovzbd\tr0, r0",
        "\tbicpsrb\t$0xa0",            # clear N|F -> leaves Z|L|C = 0x45
        "\tsprb\tupsr, r1",
        "\tmovzbd\tr1, r1",
        "\tlshd\t$8, r1",
        "\tord\tr1, r0",
        "\tlprb\tupsr, $0",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    ctl_cases.append(_case("thk_upsr_ops", "ctl.flow.psr.upsr", "ns32k.inst.control",
                           _enc_op("bispsrb 0xe5"), exp0=0x45e5))

    # CXPD / RXP (external procedure descriptor call using current MOD)
    sb.add_thunk("thk_cxpd_target", [
        "\tmovd\t$0x00c0ffee, r0",
        "\trxp\t0",
    ])
    sb.add_thunk("thk_cxpd_rxp", _std_prologue("r3") + [
        "\tmovd\t40(r2), r3",          # scratch holds 32-bit procedure descriptor
        "\tsprw\tmod, r0",              # current 16-bit MOD
        "\tmovzwd\tr0, r0",
        "\taddr\tthk_cxpd_target(pc), r1",
        "\taddr\t_image_start(pc), r2",
        "\tsubd\tr2, r1",               # offset from PB (_image_start)
        "\tlshd\t$16, r1",
        "\tord\tr1, r0",
        "\tmovd\tr0, 0(r3)",            # descriptor = (offset << 16) | mod
        "\tmovqd\t0, r0",
        "\tcxpd\t0(r3)",
        "\tmovd\t8(fp), r2",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3"))
    # Gate CXPD/RXP on CAP_NS32K_PRIV (requires MOD/PB set up by standalone runtime)
    sb.add_group("ctl.flow", CAP_NS32K_BASE, 0, 0, ctl_cases)
    sb.add_group("ctl.module", CAP_NS32K_BASE | CAP_NS32K_PRIV, 0, 0, [
        _case("thk_cxpd_rxp", "ctl.module.cxpd_rxp.0", "ns32k.inst.module",
              _enc_op("cxpd 0(r3)"), exp0=0x00c0ffee),
    ])

    # =========================================================================
    # 11. fp.ieee — NS32081 / NS32381 IEEE-754 FPU (single F & double L)
    # =========================================================================
    fp_cases: list[dict] = []

    for mnem in ("addf", "subf", "mulf", "divf"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tlfsr\t$0",               # RN, no traps enabled
            "\tmovf\t0(r2), f0",        # dest
            "\tmovf\t8(r2), f2",        # src
            f"\t{mnem}\tf2, f0",
            "\tmovf\tf0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    for mnem in ("addl", "subl", "mull", "divl"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tlfsr\t$0",
            "\tmovl\t0(r2), f0",        # even regs f0, f2 for NS32081 compatibility!
            "\tmovl\t8(r2), f2",
            f"\t{mnem}\tf2, f0",
            "\tmovl\tf0, 24(r2)",
        ] + _std_epilogue())

    fp_cases.append(_case("thk_addf", "fp.ieee.add_sub.addf", "ns32k.inst.fp_arith",
                          _enc_op("addf f2, f0"), in0=f32_bits(1.5), in1=f32_bits(2.25), exp0=f32_bits(3.75)))
    fp_cases.append(_case("thk_subf", "fp.ieee.add_sub.subf", "ns32k.inst.fp_arith",
                          _enc_op("subf f2, f0"), in0=f32_bits(1.5), in1=f32_bits(2.25), exp0=f32_bits(-0.75)))
    fp_cases.append(_case("thk_mulf", "fp.ieee.mul_div.mulf", "ns32k.inst.fp_arith",
                          _enc_op("mulf f2, f0"), in0=f32_bits(-3.5), in1=f32_bits(4.0), exp0=f32_bits(-14.0)))
    fp_cases.append(_case("thk_divf", "fp.ieee.mul_div.divf", "ns32k.inst.fp_arith",
                          _enc_op("divf f2, f0"), in0=f32_bits(7.5), in1=f32_bits(2.5), exp0=f32_bits(3.0)))

    fp_cases.append(_case("thk_addl", "fp.ieee.add_sub.addl", "ns32k.inst.fp_arith",
                          _enc_op("addl f2, f0"), in0=f64_bits(1.5), in1=f64_bits(-0.125), exp0=f64_bits(1.375)))
    fp_cases.append(_case("thk_subl", "fp.ieee.add_sub.subl", "ns32k.inst.fp_arith",
                          _enc_op("subl f2, f0"), in0=f64_bits(10.0), in1=f64_bits(3.25), exp0=f64_bits(6.75)))
    fp_cases.append(_case("thk_mull", "fp.ieee.mul_div.mull", "ns32k.inst.fp_arith",
                          _enc_op("mull f2, f0"), in0=f64_bits(-1.5), in1=f64_bits(-2.5), exp0=f64_bits(3.75)))
    fp_cases.append(_case("thk_divl", "fp.ieee.mul_div.divl", "ns32k.inst.fp_arith",
                          _enc_op("divl f2, f0"), in0=f64_bits(22.0), in1=f64_bits(8.0), exp0=f64_bits(2.75)))

    # NEGf / ABSf / MOVf (F & L)
    sb.add_thunk("thk_neg_abs_f", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovf\t0(r2), f0",
        "\tnegf\tf0, f2",
        "\tabsf\tf2, f4",
        "\tmovf\tf2, 24(r2)",           # lo = -x
        "\tmovf\tf4, 28(r2)",           # hi = |x|
    ] + _std_epilogue())
    fp_cases.append(_case("thk_neg_abs_f", "fp.ieee.neg_abs_mov.f", "ns32k.inst.fp_arith",
                          _enc_op("negf f0, f2"), in0=f32_bits(3.25),
                          exp0=(f32_bits(3.25) << 32) | f32_bits(-3.25)))

    sb.add_thunk("thk_negl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tnegl\tf0, f2",
        "\tmovl\tf2, 24(r2)",
    ] + _std_epilogue())
    sb.add_thunk("thk_absl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tabsl\tf0, f2",
        "\tmovl\tf2, 24(r2)",
    ] + _std_epilogue())
    fp_cases.append(_case("thk_negl", "fp.ieee.neg_abs_mov.negl", "ns32k.inst.fp_arith",
                          _enc_op("negl f0, f2"), in0=f64_bits(-9.5), exp0=f64_bits(9.5)))
    fp_cases.append(_case("thk_absl", "fp.ieee.neg_abs_mov.absl", "ns32k.inst.fp_arith",
                          _enc_op("absl f0, f2"), in0=f64_bits(-9.5), exp0=f64_bits(9.5)))

    # CMPF / CMPL (Z, N; L is ALWAYS cleared!)
    sb.add_thunk("thk_cmpl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tmovl\t8(r2), f2",
        "\tlprb\tupsr, $0x04",          # pre-set L=1 to verify CMPL clears L!
        "\tcmpl\tf0, f2",
        "\tsprb\tupsr, r0",
        "\tmovzbd\tr0, r0",
        "\tandd\t$0xc4, r0",            # N|Z|L
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    fp_cases.append(_case("thk_cmpl", "fp.ieee.cmp.eq", "ns32k.inst.fp_arith",
                          _enc_op("cmpl f0, f2"), in0=f64_bits(2.5), in1=f64_bits(2.5), exp0=PSR_Z))
    fp_cases.append(_case("thk_cmpl", "fp.ieee.cmp.gt", "ns32k.inst.fp_arith",
                          _enc_op("cmpl f0, f2"), in0=f64_bits(3.5), in1=f64_bits(2.5), exp0=PSR_N))
    fp_cases.append(_case("thk_cmpl", "fp.ieee.cmp.lt", "ns32k.inst.fp_arith",
                          _enc_op("cmpl f0, f2"), in0=f64_bits(-1.0), in1=f64_bits(2.5), exp0=0))

    # Conversions: MOVFL, MOVLF, MOVDF/MOVDL, ROUNDLD, TRUNCLD, FLOORLD
    sb.add_thunk("thk_movfl", _std_prologue() + [
        "\tlfsr\t$0", "\tmovfl\t0(r2), f0", "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    sb.add_thunk("thk_movlf", _std_prologue() + [
        "\tlfsr\t$0", "\tmovlf\t0(r2), f0", "\tmovf\tf0, 24(r2)", "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    sb.add_thunk("thk_movdl", _std_prologue() + [
        "\tlfsr\t$0", "\tmovdl\t0(r2), f0", "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    for mnem in ("roundld", "truncld", "floorld"):
        sb.add_thunk(f"thk_{mnem}", _std_prologue() + [
            "\tlfsr\t$0",
            "\tmovl\t0(r2), f0",
            f"\t{mnem}\tf0, r0",
            "\tmovd\tr0, 24(r2)",
            "\tmovqd\t0, 28(r2)",
        ] + _std_epilogue())

    fp_cases.append(_case("thk_movfl", "fp.ieee.cvt.movfl", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("movfl 0(r2), f0"), in0=f32_bits(-12.75), exp0=f64_bits(-12.75)))
    fp_cases.append(_case("thk_movlf", "fp.ieee.cvt.movlf", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("movlf 0(r2), f0"), in0=f64_bits(6.125), exp0=f32_bits(6.125)))
    fp_cases.append(_case("thk_movdl", "fp.ieee.cvt.movdl", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("movdl 0(r2), f0"), in0=(-123456) & MASK32, exp0=f64_bits(-123456.0)))
    # roundld: round-to-nearest-even (2.5 -> 2, 3.5 -> 4, -2.5 -> -2)
    fp_cases.append(_case("thk_roundld", "fp.ieee.cvt.round_even2", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("roundld f0, r0"), in0=f64_bits(2.5), exp0=2))
    fp_cases.append(_case("thk_roundld", "fp.ieee.cvt.round_even4", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("roundld f0, r0"), in0=f64_bits(3.5), exp0=4))
    fp_cases.append(_case("thk_truncld", "fp.ieee.cvt.trunc_neg", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("truncld f0, r0"), in0=f64_bits(-2.75), exp0=(-2) & MASK32))
    fp_cases.append(_case("thk_floorld", "fp.ieee.cvt.floor_neg", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("floorld f0, r0"), in0=f64_bits(-2.25), exp0=(-3) & MASK32))

    # All 4 FSR rounding modes (RM bits 7..8): 00=RN, 01=RZ, 10=RP, 11=RM
    # Test 1.0f / 3.0f and -1.0f / 3.0f in all 4 modes!
    sb.add_thunk("thk_divf_rm", _std_prologue() + [
        "\tlfsr\t16(r2)",              # set FSR RM
        "\tmovf\t0(r2), f0",
        "\tmovf\t8(r2), f2",
        "\tdivf\tf2, f0",
        "\tsfsr\tr1",                   # capture FSR (IF bit 6 set!)
        "\tlfsr\t$0",
        "\tmovf\tf0, 24(r2)",
        "\tandd\t$0x40, r1",            # IF flag
        "\tmovd\tr1, 28(r2)",
    ] + _std_epilogue())
    # 1.0f / 3.0f = 0x3eaaaaab (RN, RP), 0x3eaaaaaa (RZ, RM)
    # -1.0f / 3.0f = 0xbeaaaaab (RN, RM), 0xbeaaaaaa (RZ, RP)
    for tag, num, rm_bits, exp_f32 in [
        ("pos_rn",  1.0, 0x000, 0x3eaaaaab),
        ("pos_rz",  1.0, 0x080, 0x3eaaaaaa),
        ("pos_rp",  1.0, 0x100, 0x3eaaaaab),
        ("pos_rm",  1.0, 0x180, 0x3eaaaaaa),
        ("neg_rn", -1.0, 0x000, 0xbeaaaaab),
        ("neg_rz", -1.0, 0x080, 0xbeaaaaaa),
        ("neg_rp", -1.0, 0x100, 0xbeaaaaaa),
        ("neg_rm", -1.0, 0x180, 0xbeaaaaab),
    ]:
        fp_cases.append(_case("thk_divf_rm", f"fp.ieee.round_modes.{tag}", "ns32k.inst.fp_cvt_fsr",
                              _enc_op("divf f2, f0"), in0=f32_bits(num), in1=f32_bits(3.0),
                              in2=rm_bits, exp0=(0x40 << 32) | exp_f32))

    # LFSR / SFSR readback of RM & SWF bits
    sb.add_thunk("thk_fsr_rw", _std_prologue() + [
        "\tmovd\t0(r2), r0",
        "\tlfsr\tr0",
        "\tsfsr\tr1",
        "\tlfsr\t$0",
        "\tandd\t$0x0000ffff, r1",
        "\tmovd\tr1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    fp_cases.append(_case("thk_fsr_rw", "fp.ieee.fsr.rw", "ns32k.inst.fp_cvt_fsr",
                          _enc_op("lfsr r0"), in0=0x0000a580, exp0=0x0000a580))

    sb.add_group("fp.ieee", CAP_NS32K_BASE | CAP_NS32K_FPU, 0, 0, fp_cases)

    # =========================================================================
    # 12. trap.sync — SVC(5), DVZ(6), FLG(7), BPT(8), TRC(9), UND(10)
    # =========================================================================
    trap_cases: list[dict] = []

    sb.add_thunk("thk_trap_svc", _std_prologue() + ["\tsvc"] + _std_epilogue())
    sb.add_thunk("thk_trap_bpt", _std_prologue() + ["\tbpt"] + _std_epilogue())
    sb.add_thunk("thk_trap_flag_set", _std_prologue() + [
        "\tbispsrb\t$0x20", "\tflag",
    ] + _std_epilogue())
    sb.add_thunk("thk_trap_flag_clr", _std_prologue() + [
        "\tlprb\tupsr, $0", "\tflag", "\tmovqd\t1, 24(r2)", "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())
    sb.add_thunk("thk_trap_dvz", _std_prologue() + [
        "\tmovqd\t7, r0", "\tmovqd\t0, r1", "\tdivd\tr1, r0",
    ] + _std_epilogue())
    sb.add_thunk("thk_trap_und", _std_prologue() + [
        "\t.byte 0x0e, 0xff, 0xff",     # undefined Format 5 encoding -> UND (vector 10)
    ] + _std_epilogue())
    sb.add_thunk("thk_trap_trc", _std_prologue() + [
        "\tbispsrb\t$0x02",             # set PSR[T] -> TRC after next instruction!
        "\tnop",
        "\tnop",
    ] + _std_epilogue())

    trap_cases.append(_case("thk_trap_svc", "trap.sync.svc", "ns32k.behav.traps_sync",
                            _enc_op("svc"), exp0=5, exp_trap=OG_TRAP_OTHER))
    trap_cases.append(_case("thk_trap_bpt", "trap.sync.bpt", "ns32k.behav.traps_sync",
                            _enc_op("bpt"), exp0=8, exp_trap=OG_TRAP_OTHER))
    trap_cases.append(_case("thk_trap_flag_set", "trap.sync.flag.set", "ns32k.behav.traps_sync",
                            _enc_op("flag"), exp0=7, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_trap_flag_clr", "trap.sync.flag.clr", "ns32k.behav.traps_sync",
                            _enc_op("flag"), exp0=1, exp_trap=OG_TRAP_NONE))
    trap_cases.append(_case("thk_trap_dvz", "trap.sync.dvz", "ns32k.behav.traps_sync",
                            _enc_op("divd r1, r0"), exp0=6, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_trap_und", "trap.sync.und", "ns32k.behav.traps_sync",
                            0x00ffff0e, exp0=10, exp_trap=OG_TRAP_ILLEGAL))
    trap_cases.append(_case("thk_trap_trc", "trap.sync.trc", "ns32k.behav.traps_sync",
                            _enc_op("bispsrb 2"), exp0=9, exp_trap=OG_TRAP_OTHER))

    sb.add_group("trap.sync", CAP_NS32K_BASE | CAP_NS32K_TRAPS, 0, 0, trap_cases)

    # =========================================================================
    # 13. trap.fpu — CFG.F=0 UND(10), FPU div-by-zero SLAVE(3), invalid SLAVE(3)
    # =========================================================================
    fptrap_cases: list[dict] = []
    sb.add_thunk("thk_fpu_cfg0", _std_prologue() + [
        "\tsetcfg\t[]",                 # clear CFG.F
        "\taddf\tf0, f0",               # must trap UND (vector 10)!
    ] + _std_epilogue())
    sb.add_thunk("thk_fpu_div0", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovdf\t$1, f0",
        "\tmovdf\t$0, f2",
        "\tdivf\tf2, f0",               # 1.0 / 0.0 -> SLAVE/FPU trap (vector 3)
    ] + _std_epilogue())
    sb.add_thunk("thk_fpu_inv", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovdf\t$0, f0",
        "\tmovdf\t$0, f2",
        "\tdivf\tf2, f0",               # 0.0 / 0.0 -> SLAVE/FPU invalid trap (vector 3)
    ] + _std_epilogue())

    fptrap_cases.append(_case("thk_fpu_cfg0", "trap.fpu.cfg_disabled", "ns32k.behav.traps_fpu",
                              _enc_op("addf f0, f0"), exp0=10, exp_trap=OG_TRAP_ILLEGAL))
    fptrap_cases.append(_case("thk_fpu_div0", "trap.fpu.divzero", "ns32k.behav.traps_fpu",
                              _enc_op("divf f2, f0"), exp0=3, exp_trap=OG_TRAP_ARITH))
    fptrap_cases.append(_case("thk_fpu_inv", "trap.fpu.invalid", "ns32k.behav.traps_fpu",
                              _enc_op("divf f2, f0"), exp0=3, exp_trap=OG_TRAP_ARITH))
    sb.add_group("trap.fpu", CAP_NS32K_BASE | CAP_NS32K_FPU | CAP_NS32K_TRAPS | CAP_NS32K_PRIV,
                 0, 1, fptrap_cases)

    # =========================================================================
    # 14. fp.ns32381 — NS32381 Extended FPU (odd 64-bit f1..f7, DOTf, POLYf, LOGBf, SCALBf)
    # Placed after fp.ieee & trap.fpu so Format 12 traps cannot interfere with base FPU.
    # =========================================================================
    fp381_cases: list[dict] = []

    # Odd 64-bit double registers f1, f3, f5, f7 independent of even f0, f2, f4, f6!
    sb.add_thunk("thk_32381_odd_regs", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tmovl\t8(r2), f1",
        "\tmovl\t16(r2), f3",
        "\taddl\tf3, f1",               # f1 = in1 + in2 (must not clobber f0!)
        "\taddl\tf1, f0",               # f0 = in0 + in1 + in2
        "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    fp381_cases.append(_case("thk_32381_odd_regs", "fp.ns32381.odd_regs.f1_f3", "ns32k.inst.fp_32381",
                             _enc_op("addl f3, f1"),
                             in0=f64_bits(100.0), in1=f64_bits(20.0), in2=f64_bits(3.5),
                             exp0=f64_bits(123.5)))

    # DOTF / DOTL: F0 := F0 + (src1 * src2)
    sb.add_thunk("thk_dotl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tmovl\t8(r2), f2",
        "\tmovl\t16(r2), f4",
        "\tdotl\tf2, f4",
        "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    fp381_cases.append(_case("thk_dotl", "fp.ns32381.dot.l", "ns32k.inst.fp_32381",
                             _enc_op("dotl f2, f4"),
                             in0=f64_bits(10.0), in1=f64_bits(2.5), in2=f64_bits(4.0),
                             exp0=f64_bits(20.0)))

    # POLYF / POLYL: F0 := (F0 * src1) + src2
    sb.add_thunk("thk_polyl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",
        "\tmovl\t8(r2), f2",
        "\tmovl\t16(r2), f4",
        "\tpolyl\tf2, f4",
        "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    fp381_cases.append(_case("thk_polyl", "fp.ns32381.poly.l", "ns32k.inst.fp_32381",
                             _enc_op("polyl f2, f4"),
                             in0=f64_bits(3.0), in1=f64_bits(2.0), in2=f64_bits(5.5),
                             exp0=f64_bits(11.5)))

    # LOGBL & SCALBL
    sb.add_thunk("thk_logbl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f2",
        "\tlogbl\tf2, f0",
        "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    sb.add_thunk("thk_scalbl", _std_prologue() + [
        "\tlfsr\t$0",
        "\tmovl\t0(r2), f0",            # dest
        "\tmovl\t8(r2), f2",            # scale exponent
        "\tscalbl\tf2, f0",
        "\tmovl\tf0, 24(r2)",
    ] + _std_epilogue())
    fp381_cases.append(_case("thk_logbl", "fp.ns32381.logb_scalb.logbl", "ns32k.inst.fp_32381",
                             _enc_op("logbl f2, f0"), in0=f64_bits(24.0), exp0=f64_bits(4.0)))
    fp381_cases.append(_case("thk_scalbl", "fp.ns32381.logb_scalb.scalbl", "ns32k.inst.fp_32381",
                             _enc_op("scalbl f2, f0"), in0=f64_bits(1.5), in1=f64_bits(3.0),
                             exp0=f64_bits(12.0)))

    sb.add_group("fp.ns32381", CAP_NS32K_BASE | CAP_NS32K_FPU | CAP_NS32381, 0, 0, fp381_cases)

    # =========================================================================
    # 15. trap.priv — User Mode (PSR[U]=1) privileged instructions -> ILL(4)
    # =========================================================================
    priv_cases: list[dict] = []
    sb.add_thunk("thk_ill_lpr", _std_prologue() + [
        "\tbispsrw\t$0x0100",           # enter User Mode (U=1)
        "\tlprw\tpsr, $0",              # privileged -> ILL (vector 4)!
    ] + _std_epilogue())
    sb.add_thunk("thk_ill_setcfg", _std_prologue() + [
        "\tbispsrw\t$0x0100",
        "\tsetcfg\t[f]",                # privileged -> ILL (vector 4)!
    ] + _std_epilogue())
    sb.add_thunk("thk_ill_rett", _std_prologue() + [
        "\tbispsrw\t$0x0100",
        "\trett\t0",                    # privileged -> ILL (vector 4)!
    ] + _std_epilogue())

    priv_cases.append(_case("thk_ill_lpr", "trap.priv.ill_lpr", "ns32k.behav.traps_priv",
                            _enc_op("lprw psr, 0"), exp0=4, exp_trap=OG_TRAP_PRIV))
    priv_cases.append(_case("thk_ill_setcfg", "trap.priv.ill_setcfg", "ns32k.behav.traps_priv",
                            _enc_op("setcfg [f]"), exp0=4, exp_trap=OG_TRAP_PRIV))
    priv_cases.append(_case("thk_ill_rett", "trap.priv.ill_rett", "ns32k.behav.traps_priv",
                            _enc_op("rett 0"), exp0=4, exp_trap=OG_TRAP_PRIV))
    sb.add_group("trap.priv", CAP_NS32K_BASE | CAP_NS32K_TRAPS | CAP_NS32K_PRIV, 0, 1, priv_cases)

    # =========================================================================
    # 16. cpu.ns32532 — NS32532 Extensions (CFG, PSR[V] OVF(13), CINV, CFG.DE)
    # =========================================================================
    c532_cases: list[dict] = []

    sb.add_thunk("thk_532_cfg", _std_prologue() + [
        "\tsprd\tcfg, r0",              # bits 4..7 always 1, bit 1 (F) = 1 -> (r0 & 0xf2) == 0xf2
        "\tandd\t$0xf2, r0",
        "\tmovd\tr0, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())

    sb.add_thunk("thk_532_ovf_add", _std_prologue() + [
        "\tbispsrb\t$0x10",             # set PSR[V]
        "\tmovd\t$0x7fffffff, r0",
        "\taddqd\t1, r0",               # signed overflow -> OVF (vector 13)!
    ] + _std_epilogue())

    sb.add_thunk("thk_532_ovf_neg", _std_prologue() + [
        "\tbispsrb\t$0x10",
        "\tmovd\t$0x80000000, r0",
        "\tnegd\tr0, r1",               # -INT_MIN -> OVF (vector 13)!
    ] + _std_epilogue())

    sb.add_thunk("thk_532_cinv", _std_prologue() + [
        "\tmovqd\t0, r0",
        "\tcinv\t[a,i,d], r0",          # invalidate all I & D caches
        "\tmovqd\t1, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue())

    # Direct-Exception mode (CFG.DE = bit 8): point temp IDT[5] directly at local SVC handler,
    # execute SVC, handler sets r5=0x532de and RETTs back, then restore INTBASE & CFG.DE=0!
    sb.add_thunk("thk_532_direct_exc", _std_prologue("r3, r4, r5") + [
        "\tmovd\t40(r2), r3",           # scratch holds 16-entry Direct IDT
        "\tsprd\tintbase, r4",          # save original INTBASE
        "\taddr\t.Lde_svc_h(pc), r0",
        "\tmovd\tr0, 20(r3)",           # IDT[5] = direct 32-bit handler addr!
        "\tlprd\tintbase, r3",
        "\tsprd\tcfg, r1",
        "\tord\t$0x100, r1",            # set CFG.DE (bit 8)
        "\tlprd\tcfg, r1",
        "\tmovqd\t0, r5",
        "\tsvc",                        # triggers Direct-Exception SVC!
        "\tbr\t.Lde_after",
        ".Lde_svc_h:",
        "\tmovd\t$0x532de, r5",
        "\taddqd\t1, 0(sp)",            # advance return PC past 1-byte SVC!
        "\trett\t0",                    # Direct-Exception RETT pops 4B PC + 2B pad + 2B PSR?
        ".Lde_after:",
        "\tbicd\t$0x100, r1",           # clear CFG.DE
        "\tlprd\tcfg, r1",
        "\tlprd\tintbase, r4",          # restore original INTBASE
        "\tmovd\tr5, 24(r2)",
        "\tmovqd\t0, 28(r2)",
    ] + _std_epilogue("r3, r4, r5"))

    c532_cases.append(_case("thk_532_cfg", "cpu.ns32532.cfg.sprd", "ns32k.inst.ns32532",
                            _enc_op("sprd cfg, r0"), exp0=0xf2))
    c532_cases.append(_case("thk_532_ovf_add", "cpu.ns32532.ovf.add", "ns32k.behav.traps_ns32532_ovf",
                            _enc_op("addqd 1, r0"), exp0=13, exp_trap=OG_TRAP_ARITH))
    c532_cases.append(_case("thk_532_ovf_neg", "cpu.ns32532.ovf.neg", "ns32k.behav.traps_ns32532_ovf",
                            _enc_op("negd r0, r1"), exp0=13, exp_trap=OG_TRAP_ARITH))
    c532_cases.append(_case("thk_532_cinv", "cpu.ns32532.cinv.all", "ns32k.inst.ns32532",
                            _enc_op("cinv [a,i,d], r0"), exp0=1))
    c532_cases.append(_case("thk_532_direct_exc", "cpu.ns32532.direct_exc.svc", "ns32k.inst.ns32532",
                            _enc_op("svc"), exp0=0x532de))

    sb.add_group("cpu.ns32532", CAP_NS32K_BASE | CAP_NS32532 | CAP_NS32K_TRAPS | CAP_NS32K_PRIV,
                 0, 1, c532_cases)

    # Cross-generation guards: NS32381 ops trap UND(10) on NS32081; NS32532 CINV traps UND(10) on NS32016/NS32032!
    sb.add_group("guard.no_381", CAP_NS32K_BASE | CAP_NS32K_FPU | CAP_NS32K_TRAPS, CAP_NS32381, 0, [
        _case("thk_logbl", "guard.no_381.logbl", "ns32k.behav.gen_guard",
              _enc_op("logbl f2, f0"), in0=f64_bits(24.0), exp0=10, exp_trap=OG_TRAP_ILLEGAL),
    ])
    sb.add_group("guard.no_532", CAP_NS32K_BASE | CAP_NS32K_TRAPS | CAP_NS32K_PRIV, CAP_NS32532, 1, [
        _case("thk_532_cinv", "guard.no_532.cinv", "ns32k.behav.gen_guard",
              _enc_op("cinv [a,i,d], r0"), exp0=10, exp_trap=OG_TRAP_ILLEGAL),
    ])

    cov = load_coverage("ns32k")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "ns32k",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
