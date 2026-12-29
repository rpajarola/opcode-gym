"""
16-bit x86 (Intel 8086/8088, 80186/80188, NEC V20/V30, Intel 80286 Real &
Protected Mode, Intel 8087/80287 FPU) test suite generator for opcode-gym
(MIT License).
"""

from __future__ import annotations

import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import MASK64, f32_bits, f64_bits, sext
from tools.asm.x86_16 import X86_16Assembler
from tools.coverage import compute_counts, load_coverage

# Capability bits (must match rt/x86_16/rt_*.S)
CAP_X86_8086 = 1 << 0
CAP_X86_186 = 1 << 1
CAP_X86_NECV = 1 << 2
CAP_X86_286 = 1 << 3
CAP_X86_286_PM = 1 << 4
CAP_X86_FPU = 1 << 5
CAP_X86_287 = 1 << 6
CAP_X86_TRAPS = 1 << 7

# Quirk bits (must match rt/x86_16/rt_*.S)
QUIRK_8086_SHIFT_UNMASK = 1 << 0
QUIRK_8086_PUSH_SP = 1 << 1
QUIRK_NECV_AAD_BASE10 = 1 << 2
QUIRK_8086_FLAGS_HI1 = 1 << 3
QUIRK_8086_IDIV_MIN = 1 << 4
QUIRK_8086_DE_NEXT_IP = 1 << 5
QUIRK_8087_IEM = 1 << 6
QUIRK_8087_PROJ_INF = 1 << 7

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_FEN = 4
OG_TRAP_MEM = 5
OG_TRAP_PRIV = 6
OG_TRAP_OTHER = 7

# x86 FLAGS bit masks
FL_CF = 0x0001
FL_PF = 0x0004
FL_AF = 0x0010
FL_ZF = 0x0040
FL_SF = 0x0080
FL_OF = 0x0800
FL_ARITH = FL_CF | FL_PF | FL_AF | FL_ZF | FL_SF | FL_OF  # 0x08d5
FL_SZP = FL_SF | FL_ZF | FL_PF                            # 0x00c4


def _parity(v: int) -> int:
    return FL_PF if (bin(v & 0xff).count("1") % 2 == 0) else 0


def _szp(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    u = v & mask
    fl = _parity(u)
    if u == 0:
        fl |= FL_ZF
    if u & sign:
        fl |= FL_SF
    return fl


def _x86_add(a: int, b: int, bits: int, cin: int = 0) -> tuple[int, int]:
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    s = ua + ub + (cin & 1)
    res = s & mask
    fl = _szp(res, bits)
    if s > mask:
        fl |= FL_CF
    if ((ua & 0xf) + (ub & 0xf) + (cin & 1)) > 0xf:
        fl |= FL_AF
    if ((~(ua ^ ub)) & (res ^ ua)) & sign:
        fl |= FL_OF
    return res, fl


def _x86_sub(a: int, b: int, bits: int, cin: int = 0) -> tuple[int, int]:
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    d = ua - ub - (cin & 1)
    res = d & mask
    fl = _szp(res, bits)
    if d < 0:
        fl |= FL_CF
    if ((ua & 0xf) - (ub & 0xf) - (cin & 1)) < 0:
        fl |= FL_AF
    if ((ua ^ ub) & (res ^ ua)) & sign:
        fl |= FL_OF
    return res, fl


def _x86_daa(al: int, cf_in: int, af_in: int) -> tuple[int, int]:
    old_al = al & 0xff
    old_cf = cf_in & 1
    cf = 0
    af = 0
    if ((old_al & 0xf) > 9) or af_in:
        s = old_al + 6
        al = s & 0xff
        cf = old_cf or (s > 0xff)
        af = 1
    else:
        al = old_al
    if (old_al > 0x99) or old_cf:
        al = (al + 0x60) & 0xff
        cf = 1
    fl = _szp(al, 8) | (FL_CF if cf else 0) | (FL_AF if af else 0)
    return al, fl


def _x86_das(al: int, cf_in: int, af_in: int) -> tuple[int, int]:
    old_al = al & 0xff
    old_cf = cf_in & 1
    cf = 0
    af = 0
    if ((old_al & 0xf) > 9) or af_in:
        d = old_al - 6
        al = d & 0xff
        cf = old_cf or (d < 0)
        af = 1
    else:
        al = old_al
    if (old_al > 0x99) or old_cf:
        al = (al - 0x60) & 0xff
        cf = 1
    fl = _szp(al, 8) | (FL_CF if cf else 0) | (FL_AF if af else 0)
    return al, fl


def _x86_aaa(ax: int, af_in: int) -> tuple[int, int]:
    if ((ax & 0xf) > 9) or af_in:
        ax = (ax + 6) & 0xffff
        ah = ((ax >> 8) + 1) & 0xff
        ax = (ah << 8) | (ax & 0x0f)
        fl = FL_CF | FL_AF
    else:
        ax &= 0xff0f
        fl = 0
    return ax, fl


def _x86_aas(ax: int, af_in: int) -> tuple[int, int]:
    if ((ax & 0xf) > 9) or af_in:
        ax = (ax - 6) & 0xffff
        ah = ((ax >> 8) - 1) & 0xff
        ax = (ah << 8) | (ax & 0x0f)
        fl = FL_CF | FL_AF
    else:
        ax &= 0xff0f
        fl = 0
    return ax, fl


def _enc_op(insn: str) -> int:
    a = X86_16Assembler()
    a.add_source(".text\n\t" + insn + "\n")
    raw = bytes(a.assemble().code[:4]).ljust(4, b"\x00")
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
        "opcode": opcode & 0xffffffff,
        "in0": in0 & MASK64,
        "in1": in1 & MASK64,
        "in2": in2 & MASK64,
        "exp0": exp0 & MASK64,
        "exp_trap": exp_trap,
        "quirk_mask": quirk_mask & MASK64,
        "quirk_exp0": quirk_exp0 & MASK64,
    }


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
            "/* Generated by arch/x86_16/gen_suite.py (MIT License). */",
            "",
            ".text",
        ]
        for name, body in self.thunks.items():
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 1")
        arch_lbl = self.intern("x86_16")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        # struct og_case (size=72, ptr_size=2): 8 quads + .short fn, id, spec, 0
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
                    f"\t.short {c['fn']}, {self.strings[c['id']]}, {self.strings[c['spec']]}, 0"
                )
            lines.append("")

        # struct og_group (size=40, ptr_size=2): 4 quads + .short name, cases, 0, 0
        lines.append(".align 3")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.short {self.strings[g['name']]}, og_cases_{gi}, 0, 0")
        lines.append("")

        # struct og_suite (size=48, ptr_size=2): 5 quads + .short arch_name, groups, 0, 0
        lines.append(".align 3")
        lines.append(".globl og_x86_16_suite")
        lines.append("og_x86_16_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.short {arch_lbl}, og_groups, 0, 0")
        lines.append("")
        return "\n".join(lines) + "\n"


def _pro() -> list[str]:
    """Standard thunk prologue: si = ctx (ptr_size=2 at [bp+4])."""
    return ["\tpush\tbp", "\tmov\tbp, sp", "\tpush\tsi", "\tpush\tdi", "\tmov\tsi, [bp+4]"]


def _epi() -> list[str]:
    return ["\tpop\tdi", "\tpop\tsi", "\tmov\tsp, bp", "\tpop\tbp", "\tret"]


def _ret_u32(lo_reg: str = "ax", hi_reg: str = "dx") -> list[str]:
    return [
        f"\tmov\t[si+24], {lo_reg}",
        f"\tmov\t[si+26], {hi_reg}",
        "\tmov\tword ptr [si+28], 0",
        "\tmov\tword ptr [si+30], 0",
    ]


def build_x86_16_suite() -> tuple[str, dict]:
    sb = SuiteBuilder()

    # =========================================================================
    # 1. int.alu — ADD, ADC, SUB, SBB, CMP, INC, DEC, NEG, CBW, CWD (all 6 flags!)
    # =========================================================================
    alu_cases: list[dict] = []

    for op_name, is_8, has_cin in [
        ("add8", True, False), ("adc8", True, True),
        ("sub8", True, False), ("sbb8", True, True),
        ("cmp8", True, False),
        ("add16", False, False), ("adc16", False, True),
        ("sub16", False, False), ("sbb16", False, True),
        ("cmp16", False, False),
    ]:
        mnem = op_name.rstrip("0123456789")
        body = _pro() + [
            "\tmov\tax, [si+0]",
            "\tmov\tbx, [si+8]",
            "\tclc",
        ]
        if has_cin:
            body += ["\ttest\tword ptr [si+16], 1", "\tjz\t1f", "\tstc", "1:"]
        if is_8:
            body.append(f"\t{mnem}\tal, bl")
            body.append("\tmov\tah, 0")
        else:
            body.append(f"\t{mnem}\tax, bx")
        body += [
            "\tpushf", "\tpop\tdx",
            f"\tand\tdx, 0x{FL_ARITH:04x}",
        ] + _ret_u32("ax", "dx") + _epi()
        sb.add_thunk(f"thk_{op_name}", body)

    # ADD / ADC 8-bit & 16-bit
    for tag, a, b in [("basic", 0x15, 0x27), ("af_cf", 0xff, 0x01), ("ovf_p", 0x7f, 0x01), ("ovf_n", 0x80, 0x80)]:
        r, fl = _x86_add(a, b, 8)
        alu_cases.append(_case("thk_add8", f"int.alu.add_adc.add8_{tag}", "x86_16.inst.alu",
                               _enc_op("add al, bl"), in0=a, in1=b, exp0=(fl << 16) | r))
    r, fl = _x86_add(0xff, 0x00, 8, 1)
    alu_cases.append(_case("thk_adc8", "int.alu.add_adc.adc8_cin", "x86_16.inst.alu",
                           _enc_op("adc al, bl"), in0=0xff, in1=0, in2=1, exp0=(fl << 16) | r))

    for tag, a, b in [("basic", 0x1234, 0x4321), ("cf", 0xffff, 0x0001), ("ovf_p", 0x7fff, 0x0001), ("ovf_n", 0x8000, 0x8000)]:
        r, fl = _x86_add(a, b, 16)
        alu_cases.append(_case("thk_add16", f"int.alu.add_adc.add16_{tag}", "x86_16.inst.alu",
                               _enc_op("add ax, bx"), in0=a, in1=b, exp0=(fl << 16) | r))
    r, fl = _x86_add(0x7fff, 0x0000, 16, 1)
    alu_cases.append(_case("thk_adc16", "int.alu.add_adc.adc16_ovf", "x86_16.inst.alu",
                           _enc_op("adc ax, bx"), in0=0x7fff, in1=0, in2=1, exp0=(fl << 16) | r))

    # SUB / SBB / CMP
    for tag, a, b in [("basic", 0x50, 0x20), ("borrow", 0x00, 0x01), ("ovf", 0x80, 0x01)]:
        r, fl = _x86_sub(a, b, 8)
        alu_cases.append(_case("thk_sub8", f"int.alu.sub_sbb_cmp.sub8_{tag}", "x86_16.inst.alu",
                               _enc_op("sub al, bl"), in0=a, in1=b, exp0=(fl << 16) | r))
    r, fl = _x86_sub(0x0000, 0x0000, 16, 1)
    alu_cases.append(_case("thk_sbb16", "int.alu.sub_sbb_cmp.sbb16_bin", "x86_16.inst.alu",
                           _enc_op("sbb ax, bx"), in0=0, in1=0, in2=1, exp0=(fl << 16) | r))
    r, fl = _x86_sub(0x8000, 0x0001, 16)
    alu_cases.append(_case("thk_sub16", "int.alu.sub_sbb_cmp.sub16_ovf", "x86_16.inst.alu",
                           _enc_op("sub ax, bx"), in0=0x8000, in1=1, exp0=(fl << 16) | r))
    _, fl = _x86_sub(0x7fff, 0x8000, 16)
    alu_cases.append(_case("thk_cmp16", "int.alu.sub_sbb_cmp.cmp16", "x86_16.inst.alu",
                           _enc_op("cmp ax, bx"), in0=0x7fff, in1=0x8000, exp0=(fl << 16) | 0x7fff))

    # INC / DEC (must preserve CF!) & NEG
    for op_name, mnem in [("inc16", "inc"), ("dec16", "dec"), ("neg16", "neg")]:
        sb.add_thunk(f"thk_{op_name}", _pro() + [
            "\tmov\tax, [si+0]",
            "\tclc",
            "\ttest\tword ptr [si+8], 1", "\tjz\t1f", "\tstc", "1:",
            f"\t{mnem}\tax",
            "\tpushf", "\tpop\tdx",
            f"\tand\tdx, 0x{FL_ARITH:04x}",
        ] + _ret_u32("ax", "dx") + _epi())

    # INC 0xffff with CF=0 -> 0x0000, ZF=1, PF=1, AF=1, CF=0 (preserved!)
    r, fl = _x86_add(0xffff, 1, 16)
    fl = (fl & ~FL_CF)  # CF preserved as 0
    alu_cases.append(_case("thk_inc16", "int.alu.inc_dec_neg.inc_cf0", "x86_16.inst.alu",
                           _enc_op("inc ax"), in0=0xffff, in1=0, exp0=(fl << 16) | r))
    # INC 0x7fff with CF=1 -> 0x8000, OF=1, SF=1, AF=1, PF=1, CF=1 (preserved!)
    r, fl = _x86_add(0x7fff, 1, 16)
    fl = (fl & ~FL_CF) | FL_CF
    alu_cases.append(_case("thk_inc16", "int.alu.inc_dec_neg.inc_cf1", "x86_16.inst.alu",
                           _enc_op("inc ax"), in0=0x7fff, in1=1, exp0=(fl << 16) | r))
    r, fl = _x86_sub(0x0000, 1, 16)
    fl = (fl & ~FL_CF)  # CF preserved as 0
    alu_cases.append(_case("thk_dec16", "int.alu.inc_dec_neg.dec_cf0", "x86_16.inst.alu",
                           _enc_op("dec ax"), in0=0x0000, in1=0, exp0=(fl << 16) | r))
    r, fl = _x86_sub(0, 0, 16)
    alu_cases.append(_case("thk_neg16", "int.alu.inc_dec_neg.neg_0", "x86_16.inst.alu",
                           _enc_op("neg ax"), in0=0, in1=1, exp0=(fl << 16) | r))
    r, fl = _x86_sub(0, 0x8000, 16)
    alu_cases.append(_case("thk_neg16", "int.alu.inc_dec_neg.neg_min", "x86_16.inst.alu",
                           _enc_op("neg ax"), in0=0x8000, in1=0, exp0=(fl << 16) | r))

    # CBW / CWD
    sb.add_thunk("thk_cbw_cwd", _pro() + [
        "\tmov\tax, [si+0]",
        "\tcbw",
        "\tcwd",
    ] + _ret_u32("ax", "dx") + _epi())
    alu_cases.append(_case("thk_cbw_cwd", "int.alu.cbw_cwd.neg", "x86_16.inst.alu",
                           _enc_op("cbw"), in0=0x0080, exp0=0xffffff80))
    alu_cases.append(_case("thk_cbw_cwd", "int.alu.cbw_cwd.pos", "x86_16.inst.alu",
                           _enc_op("cwd"), in0=0xff7f, exp0=0x0000007f))

    sb.add_group("int.alu", CAP_X86_8086, 0, 0, alu_cases)

    # =========================================================================
    # 2. int.bcd — DAA, DAS, AAA, AAS, AAM/AAD (base 10 & custom imm8 quirk!)
    # =========================================================================
    bcd_cases: list[dict] = []

    for mnem in ("daa", "das"):
        sb.add_thunk(f"thk_{mnem}", _pro() + [
            "\tmov\tax, [si+8]",        # input flags (CF|AF)
            "\tpush\tax", "\tpopf",
            "\tmov\tax, [si+0]",
            f"\t{mnem}",
            "\tpushf", "\tpop\tdx",
            "\tand\tdx, 0x00d5",        # SF|ZF|AF|PF|CF (OF undefined on DAA/DAS)
            "\tmov\tah, 0",
        ] + _ret_u32("ax", "dx") + _epi())

    for tag, al, cfi, afi in [("norm", 0x2f, 0, 0), ("hi", 0x9a, 0, 0), ("cfaf", 0x12, 1, 1), ("99", 0x99, 0, 1)]:
        r, fl = _x86_daa(al, cfi, afi)
        bcd_cases.append(_case("thk_daa", f"int.bcd.daa_das.daa_{tag}", "x86_16.inst.bcd",
                               _enc_op("daa"), in0=al, in1=(FL_CF if cfi else 0) | (FL_AF if afi else 0),
                               exp0=(fl << 16) | r))
        r, fl = _x86_das(al, cfi, afi)
        bcd_cases.append(_case("thk_das", f"int.bcd.daa_das.das_{tag}", "x86_16.inst.bcd",
                               _enc_op("das"), in0=al, in1=(FL_CF if cfi else 0) | (FL_AF if afi else 0),
                               exp0=(fl << 16) | r))

    for mnem in ("aaa", "aas"):
        sb.add_thunk(f"thk_{mnem}", _pro() + [
            "\tmov\tax, [si+8]",
            "\tpush\tax", "\tpopf",
            "\tmov\tax, [si+0]",
            f"\t{mnem}",
            "\tpushf", "\tpop\tdx",
            "\tand\tdx, 0x0011",        # CF|AF (other flags undefined on AAA/AAS)
        ] + _ret_u32("ax", "dx") + _epi())

    for tag, ax, afi in [("adj", 0x020f, 0), ("noadj", 0x0235, 0), ("afin", 0x0201, 1)]:
        r, fl = _x86_aaa(ax, afi)
        bcd_cases.append(_case("thk_aaa", f"int.bcd.aaa_aas.aaa_{tag}", "x86_16.inst.bcd",
                               _enc_op("aaa"), in0=ax, in1=FL_AF if afi else 0, exp0=(fl << 16) | r))
        r, fl = _x86_aas(ax, afi)
        bcd_cases.append(_case("thk_aas", f"int.bcd.aaa_aas.aas_{tag}", "x86_16.inst.bcd",
                               _enc_op("aas"), in0=ax, in1=FL_AF if afi else 0, exp0=(fl << 16) | r))

    # AAM / AAD base 10 & custom base 16 (NEC V20/V30 ignores imm8 -> base 10!)
    sb.add_thunk("thk_aam10", _pro() + [
        "\tmov\tax, [si+0]", "\taam", "\tpushf", "\tpop\tdx", f"\tand\tdx, 0x{FL_SZP:04x}",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_aad10", _pro() + [
        "\tmov\tax, [si+0]", "\taad", "\tpushf", "\tpop\tdx", f"\tand\tdx, 0x{FL_SZP:04x}",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_aam16", _pro() + [
        "\tmov\tax, [si+0]", "\taam\t16", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_aad16", _pro() + [
        "\tmov\tax, [si+0]", "\taad\t16", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())

    bcd_cases.append(_case("thk_aam10", "int.bcd.aam_aad.aam10", "x86_16.inst.bcd",
                           _enc_op("aam"), in0=79, exp0=(_szp(9, 8) << 16) | 0x0709))
    bcd_cases.append(_case("thk_aad10", "int.bcd.aam_aad.aad10", "x86_16.inst.bcd",
                           _enc_op("aad"), in0=0x0709, exp0=(_szp(79, 8) << 16) | 0x004f))
    bcd_cases.append(_case("thk_aam16", "int.bcd.aam_aad.aam16_quirk", "x86_16.behav.gen_quirks",
                           _enc_op("aam 16"), in0=0x37,
                           exp0=0x0307, quirk_mask=QUIRK_NECV_AAD_BASE10, quirk_exp0=0x0505))
    bcd_cases.append(_case("thk_aad16", "int.bcd.aam_aad.aad16_quirk", "x86_16.behav.gen_quirks",
                           _enc_op("aad 16"), in0=0x0307,
                           exp0=0x0037, quirk_mask=QUIRK_NECV_AAD_BASE10, quirk_exp0=0x0025))

    sb.add_group("int.bcd", CAP_X86_8086, 0, 0, bcd_cases)

    # =========================================================================
    # 3. int.muldiv — MUL, IMUL, DIV, IDIV (8-bit & 16-bit)
    # =========================================================================
    md_cases: list[dict] = []

    sb.add_thunk("thk_mul8", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\tmul\tbl",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0801",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_imul8", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\timul\tbl",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0801",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_mul16", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\tmul\tbx",
        "\tpushf", "\tpop\tcx", "\tand\tcx, 0x0801",
        "\tmov\t[si+24], ax", "\tmov\t[si+26], dx", "\tmov\t[si+28], cx", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    sb.add_thunk("thk_imul16", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\timul\tbx",
        "\tpushf", "\tpop\tcx", "\tand\tcx, 0x0801",
        "\tmov\t[si+24], ax", "\tmov\t[si+26], dx", "\tmov\t[si+28], cx", "\tmov\tword ptr [si+30], 0",
    ] + _epi())

    md_cases.append(_case("thk_mul8", "int.muldiv.mul_imul.mul8_lo", "x86_16.inst.muldiv",
                          _enc_op("mul bl"), in0=15, in1=10, exp0=150))
    md_cases.append(_case("thk_mul8", "int.muldiv.mul_imul.mul8_hi", "x86_16.inst.muldiv",
                          _enc_op("mul bl"), in0=20, in1=20, exp0=((FL_CF | FL_OF) << 16) | 400))
    md_cases.append(_case("thk_imul8", "int.muldiv.mul_imul.imul8_fit", "x86_16.inst.muldiv",
                          _enc_op("imul bl"), in0=0xf6, in1=12, exp0=(-120) & 0xffff))
    md_cases.append(_case("thk_imul8", "int.muldiv.mul_imul.imul8_ovf", "x86_16.inst.muldiv",
                          _enc_op("imul bl"), in0=0x80, in1=0x80, exp0=((FL_CF | FL_OF) << 16) | 0x4000))
    md_cases.append(_case("thk_mul16", "int.muldiv.mul_imul.mul16", "x86_16.inst.muldiv",
                          _enc_op("mul bx"), in0=0x1234, in1=0x5678,
                          exp0=((FL_CF | FL_OF) << 32) | (0x1234 * 0x5678)))
    md_cases.append(_case("thk_imul16", "int.muldiv.mul_imul.imul16_neg", "x86_16.inst.muldiv",
                          _enc_op("imul bx"), in0=0xff00, in1=0x0010,
                          exp0=((-256 * 16) & 0xffffffff)))
    md_cases.append(_case("thk_imul16", "int.muldiv.mul_imul.imul16_ovf", "x86_16.inst.muldiv",
                          _enc_op("imul bx"), in0=0x8000, in1=0x8000,
                          exp0=((FL_CF | FL_OF) << 32) | 0x40000000))

    sb.add_thunk("thk_div8", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\tdiv\tbl", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_idiv8", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]", "\tidiv\tbl", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_div16", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tdx, [si+2]", "\tmov\tbx, [si+8]", "\tdiv\tbx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_idiv16", _pro() + [
        "\tmov\tax, [si+0]", "\tmov\tdx, [si+2]", "\tmov\tbx, [si+8]", "\tidiv\tbx",
    ] + _ret_u32("ax", "dx") + _epi())

    md_cases.append(_case("thk_div8", "int.muldiv.div_idiv.div8", "x86_16.inst.muldiv",
                          _enc_op("div bl"), in0=1000, in1=7, exp0=((1000 % 7) << 8) | (1000 // 7)))
    # -7 / 3 = quo -2 (0xfe), rem -1 (0xff) -> ax = 0xfffe
    md_cases.append(_case("thk_idiv8", "int.muldiv.div_idiv.idiv8_np", "x86_16.inst.muldiv",
                          _enc_op("idiv bl"), in0=(-7) & 0xffff, in1=3, exp0=0xfffe))
    md_cases.append(_case("thk_div16", "int.muldiv.div_idiv.div16", "x86_16.inst.muldiv",
                          _enc_op("div bx"), in0=0x00010007, in1=0x0100, exp0=(7 << 16) | 0x0100))
    # (-7) / 3 -> quo=-2 (0xfffe), rem=-1 (0xffff); 7 / (-3) -> quo=-2, rem=+1
    md_cases.append(_case("thk_idiv16", "int.muldiv.div_idiv.idiv16_np", "x86_16.inst.muldiv",
                          _enc_op("idiv bx"), in0=(-7) & 0xffffffff, in1=3, exp0=0xfffffffe))
    md_cases.append(_case("thk_idiv16", "int.muldiv.div_idiv.idiv16_pn", "x86_16.inst.muldiv",
                          _enc_op("idiv bx"), in0=7, in1=(-3) & 0xffff, exp0=0x0001fffe))
    md_cases.append(_case("thk_idiv16", "int.muldiv.div_idiv.idiv16_nn", "x86_16.inst.muldiv",
                          _enc_op("idiv bx"), in0=(-7) & 0xffffffff, in1=(-3) & 0xffff, exp0=0xffff0002))

    sb.add_group("int.muldiv", CAP_X86_8086, 0, 0, md_cases)

    # =========================================================================
    # 4. int.logic_shift — AND, OR, XOR, TEST, NOT, SHL/SHR/SAR/ROL/ROR/RCL/RCR
    # =========================================================================
    ls_cases: list[dict] = []

    for mnem in ("and", "or", "xor", "test"):
        sb.add_thunk(f"thk_{mnem}16", _pro() + [
            "\tmov\tax, [si+0]", "\tmov\tbx, [si+8]",
            "\tstc",
            f"\t{mnem}\tax, bx",
            "\tpushf", "\tpop\tdx",
            "\tand\tdx, 0x08c5",        # OF|SF|ZF|PF|CF (AF undefined on logic)
        ] + _ret_u32("ax", "dx") + _epi())

    ls_cases.append(_case("thk_and16", "int.logic.basic.and", "x86_16.inst.logic_shift",
                          _enc_op("and ax, bx"), in0=0xf0aa, in1=0x0ff0, exp0=(_szp(0x00a0, 16) << 16) | 0x00a0))
    ls_cases.append(_case("thk_or16", "int.logic.basic.or", "x86_16.inst.logic_shift",
                          _enc_op("or ax, bx"), in0=0x8000, in1=0x0001, exp0=(_szp(0x8001, 16) << 16) | 0x8001))
    ls_cases.append(_case("thk_xor16", "int.logic.basic.xor_z", "x86_16.inst.logic_shift",
                          _enc_op("xor ax, bx"), in0=0x55aa, in1=0x55aa, exp0=(_szp(0, 16) << 16) | 0))
    ls_cases.append(_case("thk_test16", "int.logic.basic.test", "x86_16.inst.logic_shift",
                          _enc_op("test ax, bx"), in0=0x8001, in1=0x8000, exp0=(_szp(0x8000, 16) << 16) | 0x8001))

    # NOT preserves all flags!
    sb.add_thunk("thk_not16", _pro() + [
        "\tmov\tax, 0x08d5", "\tpush\tax", "\tpopf",
        "\tmov\tax, [si+0]", "\tnot\tax",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x08d5",
    ] + _ret_u32("ax", "dx") + _epi())
    ls_cases.append(_case("thk_not16", "int.logic.basic.not_flags", "x86_16.inst.logic_shift",
                          _enc_op("not ax"), in0=0x55aa, exp0=(0x08d5 << 16) | 0xaa55))

    # Shift/rotate by 1 (exact CF & OF) and by CL
    for mnem in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr"):
        sb.add_thunk(f"thk_{mnem}1", _pro() + [
            "\tmov\tax, [si+0]",
            "\tclc", "\ttest\tword ptr [si+8], 1", "\tjz\t1f", "\tstc", "1:",
            f"\t{mnem}\tax, 1",
            "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0801",  # OF|CF
        ] + _ret_u32("ax", "dx") + _epi())
        sb.add_thunk(f"thk_{mnem}_cl", _pro() + [
            "\tmov\tax, [si+0]",
            "\tmov\tcl, [si+8]",
            "\tclc", "\ttest\tword ptr [si+16], 1", "\tjz\t1f", "\tstc", "1:",
            f"\t{mnem}\tax, cl",
            "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0001",  # CF
        ] + _ret_u32("ax", "dx") + _epi())

    ls_cases.append(_case("thk_shl1", "int.shift.by1.shl", "x86_16.inst.logic_shift",
                          _enc_op("shl ax, 1"), in0=0x4001, exp0=(FL_OF << 16) | 0x8002))
    ls_cases.append(_case("thk_shr1", "int.shift.by1.shr", "x86_16.inst.logic_shift",
                          _enc_op("shr ax, 1"), in0=0x8001, exp0=((FL_OF | FL_CF) << 16) | 0x4000))
    ls_cases.append(_case("thk_sar1", "int.shift.by1.sar", "x86_16.inst.logic_shift",
                          _enc_op("sar ax, 1"), in0=0x8001, exp0=(FL_CF << 16) | 0xc000))
    ls_cases.append(_case("thk_rol1", "int.shift.by1.rol", "x86_16.inst.logic_shift",
                          _enc_op("rol ax, 1"), in0=0x8001, exp0=((FL_OF | FL_CF) << 16) | 0x0003))
    ls_cases.append(_case("thk_ror1", "int.shift.by1.ror", "x86_16.inst.logic_shift",
                          _enc_op("ror ax, 1"), in0=0x0001, exp0=((FL_OF | FL_CF) << 16) | 0x8000))
    ls_cases.append(_case("thk_rcl1", "int.shift.by1.rcl", "x86_16.inst.logic_shift",
                          _enc_op("rcl ax, 1"), in0=0x4000, in1=1, exp0=(FL_OF << 16) | 0x8001))
    ls_cases.append(_case("thk_rcr1", "int.shift.by1.rcr", "x86_16.inst.logic_shift",
                          _enc_op("rcr ax, 1"), in0=0x0001, in1=1, exp0=((FL_OF | FL_CF) << 16) | 0x8000))

    # CL=0 preserves CF & value; CL=4 normal; RCL mod-17!
    ls_cases.append(_case("thk_shl_cl", "int.shift.bycl.cl0", "x86_16.inst.logic_shift",
                          _enc_op("shl ax, cl"), in0=0x1234, in1=0, in2=1, exp0=(FL_CF << 16) | 0x1234))
    ls_cases.append(_case("thk_shl_cl", "int.shift.bycl.shl4", "x86_16.inst.logic_shift",
                          _enc_op("shl ax, cl"), in0=0x1234, in1=4, exp0=(FL_CF << 16) | 0x2340))
    ls_cases.append(_case("thk_sar_cl", "int.shift.bycl.sar4", "x86_16.inst.logic_shift",
                          _enc_op("sar ax, cl"), in0=0x8128, in1=4, exp0=(FL_CF << 16) | 0xf812))
    ls_cases.append(_case("thk_rcl_cl", "int.shift.bycl.rcl17", "x86_16.inst.logic_shift",
                          _enc_op("rcl ax, cl"), in0=0xabcd, in1=17, in2=1, exp0=(FL_CF << 16) | 0xabcd))

    # CL=32 shift-count masking quirk: 0 on 8086/8088, unchanged on 80186/V30/80286!
    ls_cases.append(_case("thk_shl_cl", "int.shift.mask32.cl32_quirk", "x86_16.behav.gen_quirks",
                          _enc_op("shl ax, cl"), in0=0x1234, in1=32, in2=0,
                          exp0=0x1234, quirk_mask=QUIRK_8086_SHIFT_UNMASK, quirk_exp0=0x0000))

    sb.add_group("int.logic_shift", CAP_X86_8086, 0, 0, ls_cases)

    # =========================================================================
    # 5. mem.data_str — ModRM, LEA, LDS/LES, XCHG, XLATB, REP MOVS/STOS/CMPS/SCAS
    # =========================================================================
    ds_cases: list[dict] = []

    sb.add_thunk("thk_addr_modes", _pro() + [
        "\tmov\tbx, [si+40]",          # scratch
        "\tmov\tword ptr [bx+0], 0x1111",
        "\tmov\tword ptr [bx+4], 0x2222",
        "\tmov\tword ptr [bx+6], 0x3333",
        "\tpush\tsi",
        "\tmov\tsi, 4",
        "\tmov\tax, [bx+si]",           # 0x2222
        "\tmov\tdi, 2",
        "\txchg\tax, [bx+di+4]",        # swap with [bx+6]=0x3333 -> ax=0x3333
        "\tadd\tax, [bx+6]",            # 0x3333 + 0x2222 = 0x5555
        "\tlea\tdx, [bx+si+2]",
        "\tsub\tdx, bx",                # dx = 6
        "\t/* XLATB: table at bx+16 */",
        "\tmov\tbyte ptr [bx+16+3], 0x7a",
        "\tlea\tbx, [bx+16]",
        "\tmov\tal, 3",
        "\txlatb",                      # al = 0x7a -> ax = 0x557a
        "\tpop\tsi",
    ] + _ret_u32("ax", "dx") + _epi())
    ds_cases.append(_case("thk_addr_modes", "mem.data.addr_modes.0", "x86_16.inst.data_str",
                          _enc_op("xlatb"), exp0=(6 << 16) | 0x557a))

    # LDS / LES
    sb.add_thunk("thk_les_test", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 0x1234",
        "\tmov\t[bx+2], ds",
        "\tpush\tes",
        "\tles\tdi, [bx]",              # di = 0x1234, es = ds
        "\tmov\tax, di",
        "\tmov\tdx, es",
        "\tmov\tbx, ds",
        "\tsub\tdx, bx",                # dx = 0
        "\tpop\tes",
    ] + _ret_u32("ax", "dx") + _epi())
    ds_cases.append(_case("thk_les_test", "mem.data.addr_modes.les", "x86_16.inst.data_str",
                          _enc_op("les di, [bx]"), exp0=0x1234))

    # REP MOVSB forward & backward (DF=1) + REP STOSW + CX=0 no-op
    sb.add_thunk("thk_rep_movs", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 0x4241",  # "AB"
        "\tmov\tword ptr [bx+2], 0x4443",  # "CD"
        "\tmov\tword ptr [bx+16], 0", "\tmov\tword ptr [bx+18], 0",
        "\tpush\tsi",
        "\tcld",
        "\tmov\tsi, bx",
        "\tlea\tdi, [bx+16]",
        "\tmov\tcx, 4",
        "\trep movsb",
        "\t/* Backward copy to bx+32 */",
        "\tstd",
        "\tlea\tsi, [bx+3]",
        "\tlea\tdi, [bx+35]",
        "\tmov\tcx, 4",
        "\trep movsb",
        "\tcld",
        "\t/* CX=0 must NOT overwrite [bx+32] */",
        "\tlea\tdi, [bx+32]",
        "\tmov\tax, 0x9999",
        "\txor\tcx, cx",
        "\trep stosw",
        "\tpop\tsi",
        "\tmov\tax, [bx+16]",
        "\tmov\tdx, [bx+34]",
    ] + _ret_u32("ax", "dx") + _epi())
    ds_cases.append(_case("thk_rep_movs", "mem.str.movs_stos.fwd_bwd_cx0", "x86_16.inst.data_str",
                          _enc_op("rep movsb"), exp0=0x44434241))

    # REPE CMPSB & REPNE SCASB
    sb.add_thunk("thk_cmps_scas", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 0x4241",  # "AB"
        "\tmov\tword ptr [bx+2], 0x4458",  # "XD"
        "\tmov\tword ptr [bx+16], 0x4241", # "AB"
        "\tmov\tword ptr [bx+18], 0x4443", # "CD"
        "\tpush\tsi",
        "\tcld",
        "\tmov\tsi, bx",
        "\tlea\tdi, [bx+16]",
        "\tmov\tcx, 4",
        "\trepe cmpsb",                 # stops after byte 2 ('X' vs 'C') -> cx = 1, CF = 0
        "\tmov\tdx, cx",
        "\t/* REPNE SCASB: find 'X' in bx+0..3 */",
        "\tmov\tdi, bx",
        "\tmov\tal, 0x58",
        "\tmov\tcx, 4",
        "\trepne scasb",                # finds at idx 2 -> cx = 1, ZF = 1
        "\tmov\tax, cx",
        "\tjnz\t1f",
        "\tor\tax, 0x0100",
        "1:\tpop\tsi",
    ] + _ret_u32("ax", "dx") + _epi())
    ds_cases.append(_case("thk_cmps_scas", "mem.str.cmps_scas.0", "x86_16.inst.data_str",
                          _enc_op("repe cmpsb"), exp0=(1 << 16) | 0x0101))

    sb.add_group("mem.data_str", CAP_X86_8086, 0, 0, ds_cases)

    # =========================================================================
    # 6. ctl.flow — All 16 Jcc, LOOP/JCXZ, CALL/RET, LAHF/SAHF, PUSH SP, FLAGS
    # =========================================================================
    ctl_cases: list[dict] = []

    jcc_list = ["jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
                "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"]
    jcc_body = _pro() + ["\txor\tbx, bx", "\tmov\tcx, [si+0]"]
    for i, cc in enumerate(jcc_list):
        jcc_body += [
            "\tpush\tcx", "\tpopf",
            f"\t{cc}\t1f", "\tjmp\t2f",
            f"1:\tor\tbx, 0x{1 << i:04x}",
            "2:",
        ]
    jcc_body += ["\txor\tdx, dx"] + _ret_u32("bx", "dx") + _epi()
    sb.add_thunk("thk_jcc_all", jcc_body)

    def _jcc_mask(fl: int) -> int:
        o = bool(fl & FL_OF); c = bool(fl & FL_CF); z = bool(fl & FL_ZF)
        s = bool(fl & FL_SF); p = bool(fl & FL_PF)
        conds = [o, not o, c, not c, z, not z, (c or z), (not c and not z),
                 s, not s, p, not p, (s != o), (s == o), (z or (s != o)), (not z and (s == o))]
        return sum((1 << i) for i, b in enumerate(conds) if b)

    for tag, fl in [("0", 0), ("cz", FL_CF | FL_ZF), ("so", FL_SF | FL_OF), ("s", FL_SF), ("all", FL_ARITH)]:
        ctl_cases.append(_case("thk_jcc_all", f"ctl.flow.jcc.{tag}", "x86_16.inst.control",
                               _enc_op("jo $+2"), in0=fl, exp0=_jcc_mask(fl)))

    # LOOP / LOOPE / LOOPNE / JCXZ
    sb.add_thunk("thk_loop_jcxz", _pro() + [
        "\txor\tax, ax",
        "\tmov\tcx, 10",
        "1:\tadd\tax, cx",
        "\tloop\t1b",                  # ax = 55, cx = 0
        "\tjcxz\t2f",
        "\txor\tax, ax",
        "2:\tmov\tcx, 5",
        "\txor\tdx, dx",
        "\tcmp\tdx, dx",                # ZF=1
        "3:\tinc\tdx",
        "\tcmp\tdx, 3",                 # ZF=0 for 1,2; ZF=1 at 3
        "\tloopne\t3b",                 # stops when dx=3 -> cx=2
    ] + _ret_u32("ax", "cx") + _epi())
    ctl_cases.append(_case("thk_loop_jcxz", "ctl.flow.loop_jcxz.0", "x86_16.inst.control",
                           _enc_op("loop $+2"), exp0=(2 << 16) | 55))

    # CALL/RET imm16, LAHF/SAHF, CLC/STC/CMC, SALC (0xD6)
    sb.add_thunk("thk_sub_ret4", [
        "\tpush\tbp", "\tmov\tbp, sp",
        "\tmov\tax, [bp+4]", "\tadd\tax, [bp+6]",
        "\tpop\tbp", "\tret\t4",
    ])
    sb.add_thunk("thk_call_flags", _pro() + [
        "\tmov\tax, 100", "\tpush\tax",
        "\tmov\tax, 23", "\tpush\tax",
        "\tcall\tthk_sub_ret4",        # ax = 123, SP cleaned by ret 4
        "\tmov\tbx, ax",
        "\tstc", "\tsalc",              # al = 0xff when CF=1
        "\tmov\tdl, al",
        "\tcmc", "\tsalc",              # al = 0x00 when CF=0
        "\tmov\tdh, al",
        "\tmov\tah, 0xd5", "\tsahf", "\tlahf",
        "\tand\tah, 0xd5",
        "\tmov\tal, bl",                # ax = (0xd5 << 8) | 123
    ] + _ret_u32("ax", "dx") + _epi())
    ctl_cases.append(_case("thk_call_flags", "ctl.flow.call_flags.0", "x86_16.inst.control",
                           _enc_op("salc"), exp0=(0x00ff << 16) | 0xd57b))

    # PUSH SP quirk: pre-286 pushes SP-2 (diff = 0xfffe), 80286 pushes original SP (diff = 0)!
    sb.add_thunk("thk_push_sp", _pro() + [
        "\tmov\tax, sp",
        "\tpush\tsp",
        "\tpop\tbx",
        "\tsub\tbx, ax",                # 0xfffe on 8086/186/V30, 0x0000 on 80286!
        "\txor\tdx, dx",
    ] + _ret_u32("bx", "dx") + _epi())
    ctl_cases.append(_case("thk_push_sp", "ctl.flow.quirks.push_sp", "x86_16.behav.gen_quirks",
                           _enc_op("push sp"),
                           exp0=0x0000, quirk_mask=QUIRK_8086_PUSH_SP, quirk_exp0=0xfffe))

    # FLAGS[12:15] Real-Mode quirk: 0xF000 on 8086/186/V30, 0x0000 on 80286!
    sb.add_thunk("thk_flags_hi", _pro() + [
        "\tpushf",
        "\txor\tax, ax", "\tpush\tax", "\tpopf",
        "\tpushf", "\tpop\tax",
        "\tpopf",
        "\tand\tax, 0xf000",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    ctl_cases.append(_case("thk_flags_hi", "ctl.flow.quirks.flags_hi", "x86_16.behav.gen_quirks",
                           _enc_op("pushf"),
                           exp0=0x0000, quirk_mask=QUIRK_8086_FLAGS_HI1, quirk_exp0=0xf000))

    sb.add_group("ctl.flow", CAP_X86_8086, 0, 0, ctl_cases)

    # =========================================================================
    # 7. cpu.186 — 80186 / 80188 / V30 / 80286 Instructions
    # =========================================================================
    c186_cases: list[dict] = []

    # PUSHA / POPA (POPA must skip/ignore the saved SP slot!) + PUSH imm8/imm16
    sb.add_thunk("thk_186_pusha", _pro() + [
        "\tmov\tax, 0x1111", "\tmov\tbx, 0x2222", "\tmov\tcx, 0x3333", "\tmov\tdx, 0x4444",
        "\tpusha",
        "\tmov\tbp, sp",
        "\tmov\tword ptr [bp+6], 0xdead",   # corrupt saved SP slot -> POPA must ignore!
        "\txor\tax, ax", "\txor\tbx, bx", "\txor\tcx, cx", "\txor\tdx, dx",
        "\tpopa",
        "\tadd\tax, bx", "\tadd\tax, cx", "\tadd\tax, dx",  # 0xaaaa
        "\tpush\t-5",                   # sign-extended 0xfffb
        "\tpop\tdx",
        "\tpush\t0x1234",
        "\tpop\tcx",
        "\tadd\tdx, cx",                # 0x122f
    ] + _ret_u32("ax", "dx") + _epi())
    c186_cases.append(_case("thk_186_pusha", "cpu.186.pusha_imm.0", "x86_16.inst.186",
                            _enc_op("pusha"), exp0=(0x122f << 16) | 0xaaaa))

    # IMUL r16, r/m16, imm8/imm16 + SHIFT imm8
    sb.add_thunk("thk_186_imul_sh", _pro() + [
        "\tmov\tbx, -12",
        "\timul\tax, bx, 10",           # -120 (0xff88)
        "\timul\tcx, bx, -300",         # +3600 (0x0e10)
        "\tmov\tdx, 0x000f",
        "\tshl\tdx, 4",                 # 0x00f0
        "\tror\tdx, 4",                 # 0x000f
        "\tshl\tdx, 32",                # masked mod 32 -> still 0x000f!
        "\tadd\tdx, cx",                # 0x0e1f
    ] + _ret_u32("ax", "dx") + _epi())
    c186_cases.append(_case("thk_186_imul_sh", "cpu.186.imul_shift.0", "x86_16.inst.186",
                            _enc_op("imul ax, bx, 10"), exp0=(0x0e1f << 16) | 0xff88))

    # ENTER (level 0 and nested level 1/2 display copy!) & LEAVE
    sb.add_thunk("thk_186_l0_fn", [
        "\tenter\t4, 0",
        "\tmov\tword ptr [bp-2], 0x1234",
        "\tmov\tword ptr [bp-4], 0x4321",
        "\tmov\tax, [bp-2]",
        "\tadd\tax, [bp-4]",            # 0x5555
        "\tleave",
        "\tret",
    ])
    sb.add_thunk("thk_186_enter_l0", _pro() + [
        "\tcall\tthk_186_l0_fn",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_186_outer", [
        "\tenter\t4, 1",
        # ENTER size, 1: push BP, frame=SP, push frame at [BP-2], BP=frame, SP-=size -> local at [BP-4]
        "\tmov\tword ptr [bp-4], 0x5678",
        "\tcall\tthk_186_inner_l2",
        "\tleave",
        "\tret",
    ])
    sb.add_thunk("thk_186_inner_l2", [
        "\tenter\t2, 2",                # level 2: pushes outer display[0] ([old_bp-2]=old_bp) at [bp-2], own BP at [bp-4]
        "\tmov\tbx, [bp-2]",            # outer BP!
        "\tmov\tax, [bx-4]",            # reads 0x5678 from outer frame!
        "\tleave",
        "\tret",
    ])
    sb.add_thunk("thk_186_enter", _pro() + [
        "\tcall\tthk_186_outer",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    c186_cases.append(_case("thk_186_enter_l0", "cpu.186.enter_leave.l0", "x86_16.inst.186",
                            _enc_op("enter 4, 0"), exp0=0x5555))
    c186_cases.append(_case("thk_186_enter", "cpu.186.enter_leave.nested", "x86_16.inst.186",
                            _enc_op("enter 4, 1"), exp0=0x5678))

    # BOUND in-bounds (positive and signed-negative lower bound) + IDIV -32768/1 & -128/1
    sb.add_thunk("thk_186_bound_pos", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 10",
        "\tmov\tword ptr [bx+2], 100",
        "\tmov\tax, 42",
        "\tbound\tax, [bx]",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_186_bound_neg", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], -10",  # signed negative lower bound!
        "\tmov\tword ptr [bx+2], 100",
        "\tmov\tax, 42",
        "\tbound\tax, [bx]",            # -10 <= 42 <= 100 -> must NOT trap!
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_186_idiv_min", _pro() + [
        "\tmov\tax, 0x8000",
        "\tcwd",                        # dx:ax = -32768
        "\tmov\tcx, 1",
        "\tidiv\tcx",                   # ax = 0x8000 (-32768), dx = 0!
        "\tmov\tbx, ax",
        "\tmov\tax, 0xff80",            # -128
        "\tmov\tcl, 1",
        "\tidiv\tcl",                   # al = 0x80 (-128), ah = 0!
        "\tmov\tdx, ax",
    ] + _ret_u32("bx", "dx") + _epi())
    c186_cases.append(_case("thk_186_bound_pos", "cpu.186.bound.pos", "x86_16.inst.186",
                            _enc_op("bound ax, [bx]"), exp0=42))
    c186_cases.append(_case("thk_186_bound_neg", "cpu.186.bound.neg", "x86_16.inst.186",
                            _enc_op("bound ax, [bx]"), exp0=42))
    c186_cases.append(_case("thk_186_idiv_min", "cpu.186.idiv.min_div1", "x86_16.inst.186",
                            _enc_op("idiv cx"), exp0=(0x0080 << 16) | 0x8000))

    sb.add_group("cpu.186", CAP_X86_8086 | CAP_X86_186, 0, 0, c186_cases)

    # =========================================================================
    # 8. cpu.necv — NEC V20 / V30 Extensions (ROL4, ROR4, ADD4S, SUB4S)
    # =========================================================================
    necv_cases: list[dict] = []

    sb.add_thunk("thk_necv_rol4", _pro() + [
        "\tmov\tal, 0x05",
        "\tmov\tbl, 0xab",
        "\trol4\tbl",                   # bl -> 0xb5, al.lo -> 0x0a
        "\tmov\tah, bl",                # ax = 0xb50a
        "\tmov\tdx, ax",
        "\tror4\tbl",                   # bl -> 0xab, al.lo -> 0x05
        "\tmov\tah, bl",                # ax = 0xab05
    ] + _ret_u32("ax", "dx") + _epi())
    necv_cases.append(_case("thk_necv_rol4", "cpu.necv.rol4_ror4.0", "x86_16.inst.necv",
                            _enc_op("rol4 bl"), exp0=(0xb50a << 16) | 0xab05))

    # ADD4S / SUB4S: 4-digit packed BCD (CL=4, DS:SI + ES:DI -> ES:DI)
    sb.add_thunk("thk_necv_bcd4s", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 0x1234",   # src = 1234
        "\tmov\tword ptr [bx+16], 0x8766",  # dst = 8766 -> 8766 + 1234 = 0000 (CF=1)
        "\tpush\tsi",
        "\tcld",
        "\tmov\tsi, bx",
        "\tlea\tdi, [bx+16]",
        "\tmov\tcl, 4",
        "\tadd4s",
        "\tpushf", "\tpop\tax", "\tand\tax, 1",  # CF=1
        "\tmov\tdx, [bx+16]",           # 0x0000
        "\t/* SUB4S: 5000 - 1234 = 3766 (CF=0) */",
        "\tmov\tword ptr [bx+16], 0x5000",
        "\tmov\tsi, bx",
        "\tlea\tdi, [bx+16]",
        "\tmov\tcl, 4",
        "\tsub4s",
        "\tmov\tdx, [bx+16]",           # 0x3766
        "\tpop\tsi",
    ] + _ret_u32("dx", "ax") + _epi())
    necv_cases.append(_case("thk_necv_bcd4s", "cpu.necv.bcd_str.0", "x86_16.inst.necv",
                            _enc_op("add4s"), exp0=(1 << 16) | 0x3766))

    sb.add_group("cpu.necv", CAP_X86_8086 | CAP_X86_NECV, 0, 0, necv_cases)

    # =========================================================================
    # 9. fp.8087 — Comprehensive Intel 8087 / 80287 x87 Floating-Point Unit
    # =========================================================================
    fp_cases: list[dict] = []

    # --- 9a. Data Formats: m32 single, m64 double, m80 extended, m16/m32/m64 int, 80-bit packed BCD ---
    sb.add_thunk("thk_87_m32_cvt", _pro() + [
        "\tfninit",
        "\tfld\tdword ptr [si+0]",      # 32-bit float -> 80-bit
        "\tfstp\tqword ptr [si+24]",    # -> 64-bit double
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_m32_cvt", "fp.8087.data.fld_m32", "x86_16.inst.fpu_8087_data",
                          _enc_op("fld dword ptr [si]"),
                          in0=f32_bits(-6.75), exp0=f64_bits(-6.75)))

    sb.add_thunk("thk_87_fstp_m32", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+0]",
        "\tfstp\tdword ptr [si+24]",
        "\tfwait",
        "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fstp_m32", "fp.8087.data.fstp_m32", "x86_16.inst.fpu_8087_data",
                          _enc_op("fstp dword ptr [si]"),
                          in0=f64_bits(13.625), exp0=f32_bits(13.625)))

    # 80-bit extended precision (tbyte ptr): load 1.0 + 2^-60 (exp=0x3fff, mant=0x8000000000000008),
    # add 2^-60 (exp=0x3fc3, mant=0x8000000000000000) -> mant=0x8000000000000010, exp=0x3fff!
    sb.add_thunk("thk_87_m80_ext", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\t/* Operand A at [bx+0]: 1.0 + 2^-60 */",
        "\tmov\tword ptr [bx+0], 0x0008",
        "\tmov\tword ptr [bx+2], 0x0000",
        "\tmov\tword ptr [bx+4], 0x0000",
        "\tmov\tword ptr [bx+6], 0x8000",
        "\tmov\tword ptr [bx+8], 0x3fff",
        "\t/* Operand B at [bx+16]: 2^-60 (exp = 16383 - 60 = 0x3fc3) */",
        "\tmov\tword ptr [bx+16], 0x0000",
        "\tmov\tword ptr [bx+18], 0x0000",
        "\tmov\tword ptr [bx+20], 0x0000",
        "\tmov\tword ptr [bx+22], 0x8000",
        "\tmov\tword ptr [bx+24], 0x3fc3",
        "\tfld\ttbyte ptr [bx]",
        "\tfld\ttbyte ptr [bx+16]",
        "\tfaddp\tst(1), st(0)",
        "\tfstp\ttbyte ptr [bx+32]",
        "\tfwait",
        "\t/* Return mant_lo16 | (exp16 << 16) | (mant_hi16 << 32) */",
        "\tmov\tax, [bx+32]",
        "\tmov\tdx, [bx+40]",
        "\tmov\tcx, [bx+38]",
        "\tmov\t[si+24], ax", "\tmov\t[si+26], dx", "\tmov\t[si+28], cx", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_m80_ext", "fp.8087.data.tbyte_80bit", "x86_16.inst.fpu_8087_data",
                          _enc_op("fld tbyte ptr [bx]"),
                          exp0=(0x8000 << 32) | (0x3fff << 16) | 0x0010))

    # FILD / FIST / FISTP across m16, m32, m64
    sb.add_thunk("thk_87_int_m16_m32_m64", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfild\tword ptr [si+0]",      # -30000
        "\tfild\tdword ptr [si+8]",     # 1000000
        "\tfaddp\tst(1), st(0)",        # 970000
        "\tfist\tdword ptr [bx+0]",     # non-popping m32 store
        "\tfild\tqword ptr [si+16]",    # 1000000000000 (0xe8d4a51000)
        "\tfaddp\tst(1), st(0)",        # 1000000970000
        "\tfistp\tqword ptr [si+24]",
        "\tfwait",
        "\t/* Check FIST m32 matched 970000 (0x000ecd10) */",
        "\tcmp\tword ptr [bx+0], 0xcd10", "\tjne\t1f",
        "\tcmp\tword ptr [bx+2], 0x000e", "\tje\t2f",
        "1:\tmov\tword ptr [si+24], 0xdead",
        "2:",
    ] + _epi())
    fp_cases.append(_case("thk_87_int_m16_m32_m64", "fp.8087.data.fild_fist_16_32_64", "x86_16.inst.fpu_8087_data",
                          _enc_op("fild qword ptr [si]"),
                          in0=(-30000) & 0xffff, in1=1000000, in2=1000000000000,
                          exp0=1000000970000))

    # 80-bit Packed BCD: FBLD (18-digit positive) -> FISTP m64
    sb.add_thunk("thk_87_fbld", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\t/* 123456789012345678 in 80-bit packed BCD (LE pairs, sign=0x00) */",
        "\tmov\tword ptr [bx+0], 0x5678",
        "\tmov\tword ptr [bx+2], 0x1234",
        "\tmov\tword ptr [bx+4], 0x7890",
        "\tmov\tword ptr [bx+6], 0x3456",
        "\tmov\tword ptr [bx+8], 0x0012",
        "\tfbld\ttbyte ptr [bx]",
        "\tfistp\tqword ptr [si+24]",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_fbld", "fp.8087.data.fbld_18digit", "x86_16.inst.fpu_8087_data",
                          _enc_op("fbld tbyte ptr [bx]"), exp0=123456789012345678))

    # 80-bit Packed BCD: FILD m32 (-987654321) -> FBSTP tbyte ptr -> verify BCD bytes + sign byte 0x80!
    sb.add_thunk("thk_87_fbstp", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfild\tdword ptr [si+0]",
        "\tfbstp\ttbyte ptr [bx]",
        "\tfwait",
        "\tmov\tax, [bx+0]",            # 0x4321
        "\tmov\tdx, [bx+2]",            # 0x8765
        "\tmov\tcl, [bx+4]",            # 0x09
        "\tmov\tch, [bx+9]",            # 0x80 (negative sign!)
        "\tmov\t[si+24], ax", "\tmov\t[si+26], dx", "\tmov\t[si+28], cx", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fbstp", "fp.8087.data.fbstp_neg", "x86_16.inst.fpu_8087_data",
                          _enc_op("fbstp tbyte ptr [bx]"),
                          in0=(-987654321) & 0xffffffff,
                          exp0=(0x8009 << 32) | 0x87654321))

    # All 7 Built-in ROM Constants: FLDZ, FLD1, FLDPI, FLDL2T, FLDL2E, FLDLG2, FLDLN2
    for cname, expected_bits in [
        ("fldz",   0x0000000000000000),
        ("fld1",   0x3ff0000000000000),
        ("fldpi",  0x400921fb54442d18),
        ("fldl2t", 0x400a934f0979a371),
        ("fldl2e", 0x3ff71547652b82fe),
        ("fldlg2", 0x3fd34413509f79ff),
        ("fldln2", 0x3fe62e42fefa39ef),
    ]:
        sb.add_thunk(f"thk_87_{cname}", _pro() + [
            "\tfninit", f"\t{cname}", "\tfstp\tqword ptr [si+24]", "\tfwait",
        ] + _epi())
        fp_cases.append(_case(f"thk_87_{cname}", f"fp.8087.const.{cname}", "x86_16.inst.fpu_8087_data",
                              _enc_op(cname), exp0=expected_bits))

    # Register stack ops: FXCH, FLD st(i), FST st(i), FDECSTP, FINCSTP, FFREE
    sb.add_thunk("thk_87_stack_ops", _pro() + [
        "\tfninit",
        "\tfld1",                       # st(0)=1
        "\tfld\tqword ptr [si+0]",      # st(0)=10, st(1)=1
        "\tfxch\tst(1)",                # st(0)=1, st(1)=10
        "\tfld\tst(1)",                 # st(0)=10, st(1)=1, st(2)=10
        "\tfaddp\tst(1), st(0)",        # st(0)=11, st(1)=10
        "\tfsubp\tst(1), st(0)",        # st(0)=10-11 = -1 (Wait: fsubp st(1),st(0) = st(1)-st(0) = -1)
        "\t/* Now rotate TOP down and back up via FDECSTP/FINCSTP, plus FFREE st(2) */",
        "\tfdecstp",
        "\tfincstp",
        "\tffree\tst(2)",
        "\tfstp\tqword ptr [si+24]",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_stack_ops", "fp.8087.data.stack_fxch_rot", "x86_16.inst.fpu_8087_data",
                          _enc_op("fxch st(1)"), in0=f64_bits(10.0), exp0=f64_bits(-1.0)))

    # --- 9b. Arithmetic: FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR, FI* int-mem ALU, FSQRT/FABS/FCHS, FSCALE, FPREM, FXTRACT ---
    for name, op_asm in [
        ("fadd", "faddp st(1), st(0)"),
        ("fsub", "fsubp st(1), st(0)"),
        ("fsubr", "fsubrp st(1), st(0)"),
        ("fmul", "fmulp st(1), st(0)"),
        ("fdiv", "fdivp st(1), st(0)"),
        ("fdivr", "fdivrp st(1), st(0)"),
    ]:
        sb.add_thunk(f"thk_87_{name}", _pro() + [
            "\tfninit",
            "\tfld\tqword ptr [si+0]",
            "\tfld\tqword ptr [si+8]",
            f"\t{op_asm}",
            "\tfstp\tqword ptr [si+24]",
            "\tfwait",
        ] + _epi())

    fp_cases.append(_case("thk_87_fadd", "fp.8087.arith.fadd", "x86_16.inst.fpu_8087_arith",
                          _enc_op("faddp st(1), st(0)"),
                          in0=f64_bits(1.5), in1=f64_bits(2.25), exp0=f64_bits(3.75)))
    fp_cases.append(_case("thk_87_fsub", "fp.8087.arith.fsub", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fsubp st(1), st(0)"),
                          in0=f64_bits(10.0), in1=f64_bits(3.25), exp0=f64_bits(6.75)))
    fp_cases.append(_case("thk_87_fsubr", "fp.8087.arith.fsubr", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fsubrp st(1), st(0)"),
                          in0=f64_bits(10.0), in1=f64_bits(3.25), exp0=f64_bits(-6.75)))
    fp_cases.append(_case("thk_87_fmul", "fp.8087.arith.fmul", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fmulp st(1), st(0)"),
                          in0=f64_bits(-3.5), in1=f64_bits(4.0), exp0=f64_bits(-14.0)))
    fp_cases.append(_case("thk_87_fdiv", "fp.8087.arith.fdiv", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fdivp st(1), st(0)"),
                          in0=f64_bits(22.0), in1=f64_bits(8.0), exp0=f64_bits(2.75)))
    fp_cases.append(_case("thk_87_fdivr", "fp.8087.arith.fdivr", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fdivrp st(1), st(0)"),
                          in0=f64_bits(8.0), in1=f64_bits(22.0), exp0=f64_bits(2.75)))

    # Integer-memory ALU: FIADD, FISUB, FISUBR, FIMUL, FIDIV, FIDIVR
    sb.add_thunk("thk_87_fi_alu", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 10",
        "\tmov\tword ptr [bx+2], 4",
        "\tmov\tword ptr [bx+4], 3",
        "\tmov\tword ptr [bx+6], 36",
        "\tfninit",
        "\tfld1",                       # 1
        "\tfiadd\tword ptr [bx+0]",     # 11
        "\tfisub\tword ptr [bx+2]",     # 7
        "\tfisubr\tword ptr [bx+0]",    # 10 - 7 = 3
        "\tfimul\tword ptr [bx+2]",     # 12
        "\tfidiv\tword ptr [bx+4]",     # 4
        "\tfidivr\tword ptr [bx+6]",    # 36 / 4 = 9
        "\tfstp\tqword ptr [si+24]",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_fi_alu", "fp.8087.arith.fi_mem_alu", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fiadd word ptr [bx]"), exp0=f64_bits(9.0)))

    # FSQRT, FABS, FCHS
    sb.add_thunk("thk_87_unary", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+0]",      # -9.0
        "\tfabs",                       # 9.0
        "\tfsqrt",                      # 3.0
        "\tfchs",                       # -3.0
        "\tfstp\tqword ptr [si+24]",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_unary", "fp.8087.arith.sqrt_abs_chs", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fsqrt"), in0=f64_bits(-9.0), exp0=f64_bits(-3.0)))

    # FSCALE (positive & negative exponent)
    sb.add_thunk("thk_87_scale", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # st(1) = scale
        "\tfld\tqword ptr [si+0]",      # st(0) = value
        "\tfscale",
        "\tfstp\tqword ptr [si+24]",
        "\tfstp\tst(0)",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_scale", "fp.8087.arith.fscale_pos", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fscale"), in0=f64_bits(1.5), in1=f64_bits(3.0), exp0=f64_bits(12.0)))
    fp_cases.append(_case("thk_87_scale", "fp.8087.arith.fscale_neg", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fscale"), in0=f64_bits(12.0), in1=f64_bits(-2.0), exp0=f64_bits(3.0)))

    # FPREM: exact remainder (17.5 mod 5.0 = 2.5, q=3 -> C2=0, C0=0, C3=1, C1=1 -> SW&0x4700 = 0x4200)
    sb.add_thunk("thk_87_fprem_exact", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # st(1) = 5.0
        "\tfld\tqword ptr [si+0]",      # st(0) = 17.5
        "\tfprem",
        "\tfnstsw\t[bx]",
        "\tfadd\tst(0), st(0)",         # 2.5 * 2 = 5 (integer check!)
        "\tfistp\tword ptr [bx+2]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tax, [bx+2]",            # 5
        "\tmov\tdx, [bx]",
        "\tand\tdx, 0x4700",            # 0x4200 (C3=1, C1=1, C2=0, C0=0)
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fprem_exact", "fp.8087.arith.fprem_exact", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fprem"), in0=f64_bits(17.5), in1=f64_bits(5.0),
                          exp0=(0x4200 << 16) | 5))

    # FPREM incomplete reduction (2^70 mod 3.0 -> exp diff >= 64 -> C2 = 1!)
    sb.add_thunk("thk_87_fprem_incomp", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # st(1) = 3.0
        "\tfld\tqword ptr [si+0]",      # st(0) = 2^70
        "\tfprem",
        "\tfnstsw\t[bx]",
        "\tfstp\tst(0)", "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tax, [bx]",
        "\tand\tax, 0x0400",            # C2 = 1 (incomplete!)
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fprem_incomp", "fp.8087.arith.fprem_c2", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fprem"), in0=f64_bits(float(1 << 70)), in1=f64_bits(3.0),
                          exp0=0x0400))

    # FXTRACT: 12.0 = 1.5 * 2^3 -> st(0)=1.5 (x2=3), st(1)=3.0
    sb.add_thunk("thk_87_fxtract", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfld\tqword ptr [si+0]",      # 12.0
        "\tfxtract",                    # st(0)=1.5, st(1)=3.0
        "\tfadd\tst(0), st(0)",         # 3.0
        "\tfistp\tword ptr [bx+0]",     # 3 (2 * mantissa)
        "\tfistp\tword ptr [bx+2]",     # 3 (exponent)
        "\tfwait",
        "\tmov\tax, [bx+0]",
        "\tmov\tdx, [bx+2]",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fxtract", "fp.8087.arith.fxtract", "x86_16.inst.fpu_8087_arith",
                          _enc_op("fxtract"), in0=f64_bits(12.0), exp0=(3 << 16) | 3))

    # --- 9c. Comparisons, Classification (FTST/FICOMP/FXAM), Rounding, Precision & 8087 Quirks ---
    sb.add_thunk("thk_87_cmp", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # st(1) = b
        "\tfld\tqword ptr [si+0]",      # st(0) = a
        "\tfcompp",
        "\tfnstsw\t[bx]",
        "\tfwait",
        "\tmov\tax, [bx]",
        "\tand\tax, 0x4500",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_cmp", "fp.8087.cmp_ctl.gt", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=f64_bits(3.0), in1=f64_bits(2.0), exp0=0x0000))
    fp_cases.append(_case("thk_87_cmp", "fp.8087.cmp_ctl.lt", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=f64_bits(1.0), in1=f64_bits(2.0), exp0=0x0100))
    fp_cases.append(_case("thk_87_cmp", "fp.8087.cmp_ctl.eq", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=f64_bits(2.0), in1=f64_bits(2.0), exp0=0x4000))
    fp_cases.append(_case("thk_87_cmp", "fp.8087.cmp_ctl.unord_nan", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=0x7ff8000000000000, in1=f64_bits(1.0), exp0=0x4500))

    # FTST & FICOMP
    sb.add_thunk("thk_87_ftst_ficomp", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+8], 5",
        "\tfninit",
        "\tfld\tqword ptr [si+0]",      # -2.5
        "\tftst",                       # < 0 -> C0=1 (0x0100)
        "\tfnstsw\t[bx+0]",
        "\tficomp\tword ptr [bx+8]",    # -2.5 < 5 -> C0=1 (0x0100)
        "\tfnstsw\t[bx+2]",
        "\tfwait",
        "\tmov\tax, [bx+0]", "\tand\tax, 0x4500",
        "\tmov\tdx, [bx+2]", "\tand\tdx, 0x4500",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_ftst_ficomp", "fp.8087.cmp_ctl.ftst_ficomp", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("ftst"), in0=f64_bits(-2.5), exp0=(0x0100 << 16) | 0x0100))

    # FXAM across +normal, -normal, +0.0, -0.0, +Inf, -Inf, +NaN, empty
    sb.add_thunk("thk_87_fxam", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfld\tqword ptr [si+0]",
        "\tfxam",
        "\tfnstsw\t[bx]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tax, [bx]",
        "\tand\tax, 0x4700",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    for tag, bits, exp in [
        ("pnorm", f64_bits(3.5),        0x0400),
        ("nnorm", f64_bits(-3.5),       0x0600),
        ("pzero", 0x0000000000000000,   0x4000),
        ("nzero", 0x8000000000000000,   0x4200),
        ("pinf",  0x7ff0000000000000,   0x0500),
        ("ninf",  0xfff0000000000000,   0x0700),
        ("pnan",  0x7ff8000000000000,   0x0100),
    ]:
        fp_cases.append(_case("thk_87_fxam", f"fp.8087.cmp_ctl.fxam_{tag}", "x86_16.inst.fpu_8087_cmp_ctl",
                              _enc_op("fxam"), in0=bits, exp0=exp))

    sb.add_thunk("thk_87_fxam_empty", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfxam",
        "\tfnstsw\t[bx]",
        "\tfwait",
        "\tmov\tax, [bx]",
        "\tand\tax, 0x4500",            # C3=1, C2=0, C0=1 -> 0x4100 (empty!)
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fxam_empty", "fp.8087.cmp_ctl.fxam_empty", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fxam"), exp0=0x4100))

    # All 4 x87 rounding modes (CW bits 10..11) on FRNDINT(-2.5) and FRNDINT(+2.5)
    sb.add_thunk("thk_87_rc", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tmov\tax, [si+8]",
        "\tmov\t[bx], ax",
        "\tfldcw\t[bx]",
        "\tfld\tqword ptr [si+0]",
        "\tfrndint",
        "\tfistp\tword ptr [bx+2]",
        "\tfwait",
        "\tmov\tax, [bx+2]",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    for tag, val, rc, exp in [
        ("rn_n", -2.5, 0x037f, (-2) & 0xffff),
        ("rd_n", -2.5, 0x077f, (-3) & 0xffff),
        ("ru_n", -2.5, 0x0b7f, (-2) & 0xffff),
        ("rz_n", -2.5, 0x0f7f, (-2) & 0xffff),
        ("rd_p",  2.5, 0x077f, 2),
        ("ru_p",  2.5, 0x0b7f, 3),
    ]:
        fp_cases.append(_case("thk_87_rc", f"fp.8087.cmp_ctl.rc_{tag}", "x86_16.inst.fpu_8087_cmp_ctl",
                              _enc_op("frndint"), in0=f64_bits(val), in1=rc, exp0=exp))

    # Precision Control (CW bits 8..9 PC): 1.0 + 2^-30 under PC=0 (24-bit) -> 1.0 vs PC=2 (53-bit) -> 1.0+2^-30
    sb.add_thunk("thk_87_pc", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tmov\tax, [si+16]",           # CW
        "\tmov\t[bx], ax",
        "\tfldcw\t[bx]",
        "\tfld\tqword ptr [si+0]",      # 1.0
        "\tfld\tqword ptr [si+8]",      # 2^-30
        "\tfaddp\tst(1), st(0)",
        "\tfstp\tqword ptr [si+24]",
        "\tfwait",
    ] + _epi())
    fp_cases.append(_case("thk_87_pc", "fp.8087.cmp_ctl.pc24", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fldcw [bx]"),
                          in0=f64_bits(1.0), in1=f64_bits(2.0 ** -30), in2=0x007f,
                          exp0=f64_bits(1.0)))
    fp_cases.append(_case("thk_87_pc", "fp.8087.cmp_ctl.pc53", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fldcw [bx]"),
                          in0=f64_bits(1.0), in1=f64_bits(2.0 ** -30), in2=0x027f,
                          exp0=f64_bits(1.0 + 2.0 ** -30)))

    # 8087/287 Infinity Control (CW bit 12 IC): IC=0 projective (-Inf == +Inf on 8087/287, < on 387+);
    # IC=1 affine (-Inf < +Inf on ALL x87!)
    sb.add_thunk("thk_87_inf_ctl", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tmov\tax, [si+0]",            # CW (0x037f IC=0 or 0x137f IC=1)
        "\tmov\t[bx], ax",
        "\tfldcw\t[bx]",
        "\tfld1", "\tfldz", "\tfdivp\tst(1), st(0)",  # +Inf
        "\tfld\tst(0)", "\tfchs",                      # st(0)=-Inf, st(1)=+Inf
        "\tfcompp",
        "\tfnstsw\t[bx]",
        "\tfwait",
        "\tmov\tax, [bx]",
        "\tand\tax, 0x4500",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_inf_ctl", "fp.8087.cmp_ctl.ic_proj_quirk", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=0x037f,
                          exp0=0x0100, quirk_mask=QUIRK_8087_PROJ_INF, quirk_exp0=0x4000))
    fp_cases.append(_case("thk_87_inf_ctl", "fp.8087.cmp_ctl.ic_affine", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fcompp"), in0=0x137f, exp0=0x0100))

    # 8087 FNDISI/FNENI IEM quirk: sets CW bit 7 (0x0080) on 8087, NOP (0) on 80287+
    sb.add_thunk("thk_87_iem", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfndisi",
        "\tfnstcw\t[bx+0]",
        "\tfneni",
        "\tfnstcw\t[bx+2]",
        "\tfwait",
        "\tmov\tax, [bx+0]", "\tand\tax, 0x0080",
        "\tmov\tdx, [bx+2]", "\tand\tdx, 0x0080",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_iem", "fp.8087.cmp_ctl.iem_quirk", "x86_16.inst.fpu_8087_cmp_ctl",
                          _enc_op("fndisi"),
                          exp0=0x0000, quirk_mask=QUIRK_8087_IEM, quirk_exp0=0x0080))

    # --- 9d. All 5 Original 8087 Transcendentals: F2XM1, FYL2X, FYL2XP1, FPTAN, FPATAN ---
    sb.add_thunk("thk_87_f2xm1", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # scale (2^30)
        "\tfld\tqword ptr [si+0]",      # x in [0, 0.5]
        "\tf2xm1",
        "\tfscale",
        "\tfrndint",
        "\tfistp\tdword ptr [si+24]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_f2xm1", "fp.8087.trans.f2xm1_0", "x86_16.inst.fpu_8087_trans",
                          _enc_op("f2xm1"), in0=f64_bits(0.0), in1=f64_bits(30.0), exp0=0))
    fp_cases.append(_case("thk_87_f2xm1", "fp.8087.trans.f2xm1_half", "x86_16.inst.fpu_8087_trans",
                          _enc_op("f2xm1"), in0=f64_bits(0.5), in1=f64_bits(30.0), exp0=444758426))

    sb.add_thunk("thk_87_fyl2x", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+8]",      # st(1) = y
        "\tfld\tqword ptr [si+0]",      # st(0) = x
        "\tfyl2x",
        "\tfrndint",
        "\tfistp\tword ptr [si+24]",
        "\tfwait",
        "\tmov\tword ptr [si+26], 0", "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fyl2x", "fp.8087.trans.fyl2x_pos", "x86_16.inst.fpu_8087_trans",
                          _enc_op("fyl2x"), in0=f64_bits(8.0), in1=f64_bits(1.0), exp0=3))
    fp_cases.append(_case("thk_87_fyl2x", "fp.8087.trans.fyl2x_neg", "x86_16.inst.fpu_8087_trans",
                          _enc_op("fyl2x"), in0=f64_bits(0.25), in1=f64_bits(2.5), exp0=(-5) & 0xffff))

    sb.add_thunk("thk_87_fyl2xp1", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+16]",     # st(2) = scale (30.0)
        "\tfld\tqword ptr [si+8]",      # st(1) = y (1.0)
        "\tfld\tqword ptr [si+0]",      # st(0) = x (0.25)
        "\tfyl2xp1",                    # st(0) = y*log2(x+1), st(1) = 30.0
        "\tfscale",
        "\tfrndint",
        "\tfistp\tdword ptr [si+24]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fyl2xp1", "fp.8087.trans.fyl2xp1", "x86_16.inst.fpu_8087_trans",
                          _enc_op("fyl2xp1"), in0=f64_bits(0.25), in1=f64_bits(1.0), in2=f64_bits(30.0),
                          exp0=345667660))

    # FPTAN(pi/4): pushes y then x -> FDIVP st(1), st(0) gives tan(pi/4) = 1.0 on 8087, 287, AND 387+!
    sb.add_thunk("thk_87_fptan", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+0]",      # st(1) = -2.0
        "\tfldpi",                      # st(0) = pi
        "\tfscale",                     # pi/4
        "\tfptan",                      # st(0)=x, st(1)=y (y/x = tan(pi/4) = 1.0)
        "\tfdivp\tst(1), st(0)",        # st(0) = 1.0, st(1) = -2.0
        "\tfstp\tst(1)",                # st(0) = 1.0
        "\tfld\tqword ptr [si+8]",      # 28.0
        "\tfxch\tst(1)",                # st(0)=1.0, st(1)=28.0
        "\tfscale",                     # 2^28
        "\tfrndint",
        "\tfistp\tdword ptr [si+24]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fptan", "fp.8087.trans.fptan_pi4", "x86_16.inst.fpu_8087_trans",
                          _enc_op("fptan"), in0=f64_bits(-2.0), in1=f64_bits(28.0), exp0=268435456))

    # FPATAN(1.0 / 1.0) = pi/4
    sb.add_thunk("thk_87_fpatan", _pro() + [
        "\tfninit",
        "\tfld\tqword ptr [si+0]",      # st(2) = 30.0
        "\tfld1",                       # st(1) = y = 1.0
        "\tfld1",                       # st(0) = x = 1.0
        "\tfpatan",                     # st(0) = pi/4, st(1) = 30.0
        "\tfscale",
        "\tfrndint",
        "\tfistp\tdword ptr [si+24]",
        "\tfstp\tst(0)",
        "\tfwait",
        "\tmov\tword ptr [si+28], 0", "\tmov\tword ptr [si+30], 0",
    ] + _epi())
    fp_cases.append(_case("thk_87_fpatan", "fp.8087.trans.fpatan_1_1", "x86_16.inst.fpu_8087_trans",
                          _enc_op("fpatan"), in0=f64_bits(30.0), exp0=843314857))

    # --- 9e. Masked Exception Sticky Flags (IE/ZE/OE/UE/PE), Stack Overflow, FNCLEX, FNSTENV, FNSAVE/FRSTOR ---
    sb.add_thunk("thk_87_exc_flags", _pro() + [
        "\tmov\tbx, [si+40]",
        "\txor\tdx, dx",
        "\t/* 1. ZE (0x04): 1.0 / 0.0 */",
        "\tfninit", "\tfld1", "\tfldz", "\tfdivp\tst(1), st(0)",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0004", "\tjz\t1f", "\tor\tdx, 1",
        "1:\t/* 2. FNCLEX clears SW[5:0] */",
        "\tfnclex", "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x003f", "\tjnz\t2f", "\tor\tdx, 2",
        "2:\t/* 3. IE (0x01): 0.0 / 0.0 */",
        "\tfninit", "\tfldz", "\tfldz", "\tfdivp\tst(1), st(0)",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0001", "\tjz\t3f", "\tor\tdx, 4",
        "3:\t/* 4. PE (0x20): 1.0 / 3.0 */",
        "\tfninit", "\tmov\tword ptr [bx+8], 3", "\tfld1", "\tfidiv\tword ptr [bx+8]",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0020", "\tjz\t4f", "\tor\tdx, 8",
        "4:\t/* 5. OE (0x08): FSCALE(1.0, 20000.0) */",
        "\tfninit", "\tfld\tqword ptr [si+0]", "\tfld1", "\tfscale",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0008", "\tjz\t5f", "\tor\tdx, 16",
        "5:\t/* 6. UE (0x10): FSCALE(1.0, -20000.0) */",
        "\tfninit", "\tfld\tqword ptr [si+8]", "\tfld1", "\tfscale",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0010", "\tjz\t6f", "\tor\tdx, 32",
        "6:\t/* 7. Stack overflow (9 pushes -> IE bit 0 set!) */",
        "\tfninit",
        "\tmov\tcx, 9",
        "7:\tfld1", "\tloop\t7b",
        "\tfnstsw\t[bx]", "\tfwait",
        "\ttest\tword ptr [bx], 0x0001", "\tjz\t8f", "\tor\tdx, 64",
        "8:\tfninit",
        "\tmov\tax, dx", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_exc_flags", "fp.8087.env_exc.sticky_flags", "x86_16.inst.fpu_8087_env_exc",
                          _enc_op("fnclex"), in0=f64_bits(20000.0), in1=f64_bits(-20000.0), exp0=0x7f))

    # FNSTENV (14-byte Real-Mode env): verify TW=0xFFFF empty, then push 2 values -> TOP=6 (0x3000) & TW=0x0FFF!
    sb.add_thunk("thk_87_fnstenv", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tfnstenv\t[bx]",
        "\tfwait",
        "\tmov\tax, [bx+4]",            # TW empty = 0xffff
        "\tfld1", "\tfld1",
        "\tfnstenv\t[bx+16]",
        "\tfwait",
        "\tmov\tdx, [bx+20]",           # TW with regs 6,7 valid = 0x0fff
        "\tmov\tcx, [bx+18]",           # SW: TOP=6 -> (SW & 0x3800) == 0x3000
        "\tand\tcx, 0x3800",
        "\tcmp\tcx, 0x3000", "\tje\t1f",
        "\txor\tdx, dx",
        "1:\tfninit",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fnstenv", "fp.8087.env_exc.fnstenv_tw", "x86_16.inst.fpu_8087_env_exc",
                          _enc_op("fnstenv [bx]"), exp0=(0x0fff << 16) | 0xffff))

    # FNSAVE / FRSTOR (94-byte full state): save custom CW=0x077f + stack {3.5, 7.25}, clobber, restore & sum!
    sb.add_thunk("thk_87_fnsave_frstor", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tfninit",
        "\tmov\tword ptr [bx+120], 0x077f",
        "\tfldcw\t[bx+120]",
        "\tfld\tqword ptr [si+0]",      # 3.5
        "\tfld\tqword ptr [si+8]",      # 7.25
        "\tfnsave\t[bx]",               # saves 94 bytes AND re-initializes FPU!
        "\tfwait",
        "\t/* Clobber FPU completely */",
        "\tfldz", "\tfldz", "\tfldz",
        "\t/* Restore exact saved state */",
        "\tfrstor\t[bx]",
        "\tfnstcw\t[bx+122]",           # must be 0x077f!
        "\tfaddp\tst(1), st(0)",        # 3.5 + 7.25 = 10.75
        "\tfadd\tst(0), st(0)",         # 21.5
        "\tfadd\tst(0), st(0)",         # 43.0
        "\tfistp\tword ptr [bx+124]",   # 43
        "\tfwait",
        "\tmov\tax, [bx+124]",          # 43
        "\tmov\tdx, [bx+122]",          # 0x077f
        "\tand\tdx, 0x0fff",
        "\tfninit",
    ] + _ret_u32("ax", "dx") + _epi())
    fp_cases.append(_case("thk_87_fnsave_frstor", "fp.8087.env_exc.fnsave_frstor", "x86_16.inst.fpu_8087_env_exc",
                          _enc_op("fnsave [bx]"), in0=f64_bits(3.5), in1=f64_bits(7.25),
                          exp0=(0x077f << 16) | 43))

    sb.add_group("fp.8087", CAP_X86_8086 | CAP_X86_FPU, 0, 0, fp_cases)

    # 9f. Intel 80287-specific extensions (FNSTSW AX & FNSETPM)
    sb.add_thunk("thk_287_fstsw_ax", _pro() + [
        "\tfninit",
        "\tfld1", "\tfld1", "\tfcompp",
        "\tfnstsw\tax",
        "\tand\tax, 0x4500",            # 0x4000 (equal!)
        "\tfnsetpm",                    # NOP on 387+, sets PM on 287
        "\tfninit",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_group("fp.287", CAP_X86_8086 | CAP_X86_287, 0, 0, [
        _case("thk_287_fstsw_ax", "fp.287.ext.fnstsw_ax", "x86_16.inst.fpu_287",
              _enc_op("fnstsw ax"), exp0=0x4000),
    ])

    # =========================================================================
    # 10. trap.rm — Real-Mode IVT Exceptions (#DE, #DB, #BP, #OF, #BR, #UD)
    # =========================================================================
    trm_cases: list[dict] = []

    sb.add_thunk("thk_tr_div0", _pro() + ["\tmov\tax, 7", "\txor\tdx, dx", "\txor\tbx, bx", "\tdiv\tbx"] + _epi())
    sb.add_thunk("thk_tr_divovf", _pro() + ["\tmov\tax, 0x0100", "\tmov\tbl, 1", "\tdiv\tbl"] + _epi())
    sb.add_thunk("thk_tr_idiv_m1", _pro() + ["\tmov\tax, 0x8000", "\tcwd", "\tmov\tbx, -1", "\tidiv\tbx"] + _epi())
    sb.add_thunk("thk_tr_int3", _pro() + ["\tint3"] + _epi())
    sb.add_thunk("thk_tr_into_set", _pro() + ["\tmov\tal, 0x7f", "\tadd\tal, 1", "\tinto"] + _epi())
    sb.add_thunk("thk_tr_into_clr", _pro() + [
        "\txor\tax, ax", "\tinto", "\tmov\tax, 1", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_tr_tf", _pro() + [
        "\tpushf", "\tpop\tax", "\tor\tax, 0x0100", "\tpush\tax", "\tpopf",
        "\tnop", "\tnop",
    ] + _epi())

    trm_cases.append(_case("thk_tr_div0", "trap.rm.de.div0", "x86_16.behav.traps_rm",
                           _enc_op("div bx"), exp0=0, exp_trap=OG_TRAP_ARITH))
    trm_cases.append(_case("thk_tr_divovf", "trap.rm.de.div8_ovf", "x86_16.behav.traps_rm",
                           _enc_op("div bl"), exp0=0, exp_trap=OG_TRAP_ARITH))
    trm_cases.append(_case("thk_tr_idiv_m1", "trap.rm.de.idiv_min_m1", "x86_16.behav.traps_rm",
                           _enc_op("idiv bx"), exp0=0, exp_trap=OG_TRAP_ARITH))
    trm_cases.append(_case("thk_tr_int3", "trap.rm.bp_of_tf.int3", "x86_16.behav.traps_rm",
                           _enc_op("int3"), exp0=3, exp_trap=OG_TRAP_OTHER))
    trm_cases.append(_case("thk_tr_into_set", "trap.rm.bp_of_tf.into_set", "x86_16.behav.traps_rm",
                           _enc_op("into"), exp0=4, exp_trap=OG_TRAP_ARITH))
    trm_cases.append(_case("thk_tr_into_clr", "trap.rm.bp_of_tf.into_clr", "x86_16.behav.traps_rm",
                           _enc_op("into"), exp0=1, exp_trap=OG_TRAP_NONE))
    trm_cases.append(_case("thk_tr_tf", "trap.rm.bp_of_tf.tf_step", "x86_16.behav.traps_rm",
                           _enc_op("nop"), exp0=1, exp_trap=OG_TRAP_OTHER))
    sb.add_group("trap.rm", CAP_X86_8086 | CAP_X86_TRAPS, 0, 0, trm_cases)

    # 8086/8088-only trap: IDIV -32768 / 1 traps #DE (INT 0)! (Excluded on 80186/V30/80286)
    sb.add_thunk("thk_tr_8086_idiv", _pro() + [
        "\tmov\tax, 0x8000", "\tcwd", "\tmov\tbx, 1", "\tidiv\tbx",
    ] + _epi())
    sb.add_group("trap.8086", CAP_X86_8086 | CAP_X86_TRAPS, CAP_X86_186, 0, [
        _case("thk_tr_8086_idiv", "trap.rm.8086_idiv.min_div1", "x86_16.behav.traps_rm",
              _enc_op("idiv bx"), exp0=0, exp_trap=OG_TRAP_ARITH),
    ])

    # 80186+ traps: BOUND out-of-bounds (#BR INT 5)
    sb.add_thunk("thk_tr_bound_oob", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tmov\tword ptr [bx+0], 10",
        "\tmov\tword ptr [bx+2], 20",
        "\tmov\tax, 21",
        "\tbound\tax, [bx]",
    ] + _epi())
    sb.add_thunk("thk_tr_ud_op", _pro() + [
        "\t.byte 0xfe, 0xf8",           # 0xFE /7 is undefined on 186/286 -> #UD (INT 6)
    ] + _epi())
    sb.add_group("trap.186", CAP_X86_8086 | CAP_X86_186 | CAP_X86_TRAPS, 0, 0, [
        _case("thk_tr_bound_oob", "trap.rm.186_br_ud.bound_hi", "x86_16.behav.traps_rm",
              _enc_op("bound ax, [bx]"), exp0=5, exp_trap=OG_TRAP_ARITH),
    ])

    # =========================================================================
    # 11. cpu.286_rm — Intel 80286 Real Mode System Ops, #NM, #UD, #DE IP, #GP/#SS
    # =========================================================================
    c286rm_cases: list[dict] = []

    # SMSW (bits 15..4 = 0xFFF on 286!), LMSW MP/EM/TS, CLTS, LGDT/SGDT, LIDT/SIDT
    sb.add_thunk("thk_286_msw_dt", _pro() + [
        "\tmov\tbx, [si+40]",
        "\tsmsw\tax",
        "\tand\tax, 0xfff1",            # 0xfff0 on 80286 Real Mode!
        "\tmov\tcx, ax",
        "\t/* Set TS=1 (bit 3) via LMSW, verify, then clear via CLTS! */",
        "\tor\tax, 0x0008",
        "\tlmsw\tax",
        "\tsmsw\tdx",
        "\tclts",
        "\tsmsw\tax",
        "\tand\tdx, 0x0008",            # dx = 8 (TS was set)
        "\tand\tax, 0x0008",            # ax = 0 (TS cleared by CLTS)
        "\tor\tdx, ax",
        "\t/* LGDT / SGDT round-trip (restore real-mode IDTR untouched) */",
        "\tmov\tword ptr [bx+0], 0x0037",
        "\tmov\tword ptr [bx+2], 0x1234",
        "\tmov\tbyte ptr [bx+4], 0x05",
        "\tmov\tbyte ptr [bx+5], 0x00",
        "\tlgdt\t[bx]",
        "\tsgdt\t[bx+8]",
        "\tcmp\tword ptr [bx+8], 0x0037", "\tjne\t1f",
        "\tcmp\tword ptr [bx+10], 0x1234", "\tjne\t1f",
        "\tcmp\tbyte ptr [bx+12], 0x05", "\tjne\t1f",
        "\tcmp\tbyte ptr [bx+13], 0xff", "\tjne\t1f",  # 80286 SGDT writes 0xFF in byte 5!
        "\tor\tdx, 0x0100",
        "1:",
    ] + _ret_u32("cx", "dx") + _epi())
    c286rm_cases.append(_case("thk_286_msw_dt", "cpu.286_rm.msw_dt.0", "x86_16.inst.286_rm",
                              _enc_op("smsw ax"), exp0=(0x0108 << 16) | 0xfff0))

    # MSW.EM=1 + ESC (FNOP) -> #NM (INT 7); clear MSW.EM after
    sb.add_thunk("thk_286_nm_em", _pro() + [
        "\tsmsw\tax", "\tor\tax, 0x0004", "\tlmsw\tax",
        "\tfnop",
    ] + _epi())
    sb.add_thunk("thk_286_nm_clr", _pro() + [
        "\tsmsw\tax", "\tand\tax, 0xfff1", "\tlmsw\tax",
        "\tmov\tax, 1", "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    # PM-only instruction in Real Mode (SLDT, LAR, ARPL) -> #UD (INT 6)!
    sb.add_thunk("thk_286_ud_sldt", _pro() + ["\tsldt\tax"] + _epi())
    sb.add_thunk("thk_286_ud_lar", _pro() + ["\tlar\tax, bx"] + _epi())
    sb.add_thunk("thk_286_ud_arpl", _pro() + ["\tarpl\tax, bx"] + _epi())
    sb.add_thunk("thk_286_ud_op", _pro() + ["\t.byte 0x0f, 0x0b"] + _epi())

    c286rm_cases.append(_case("thk_286_nm_em", "cpu.286_rm.nm_ud.nm_em", "x86_16.inst.286_rm",
                              _enc_op("fnop"), exp0=7, exp_trap=OG_TRAP_FEN))
    c286rm_cases.append(_case("thk_286_nm_clr", "cpu.286_rm.nm_ud.nm_cleanup", "x86_16.inst.286_rm",
                              _enc_op("lmsw ax"), exp0=1))
    c286rm_cases.append(_case("thk_286_ud_sldt", "cpu.286_rm.nm_ud.ud_sldt", "x86_16.inst.286_rm",
                              _enc_op("sldt ax"), exp0=6, exp_trap=OG_TRAP_ILLEGAL))
    c286rm_cases.append(_case("thk_286_ud_lar", "cpu.286_rm.nm_ud.ud_lar", "x86_16.inst.286_rm",
                              _enc_op("lar ax, bx"), exp0=6, exp_trap=OG_TRAP_ILLEGAL))
    c286rm_cases.append(_case("thk_286_ud_arpl", "cpu.286_rm.nm_ud.ud_arpl", "x86_16.inst.286_rm",
                              _enc_op("arpl ax, bx"), exp0=6, exp_trap=OG_TRAP_ILLEGAL))
    c286rm_cases.append(_case("thk_286_ud_op", "cpu.286_rm.nm_ud.ud_0f0b", "x86_16.inst.286_rm",
                              0x0b0f, exp0=6, exp_trap=OG_TRAP_ILLEGAL))

    # Real-Mode 64 KiB limit violation at DS:0xFFFF -> #GP (INT 13)!
    sb.add_thunk("thk_286_rm_gp_ffff", _pro() + [
        "\tmov\tbx, 0xffff",
        "\tmov\tax, [bx]",              # word straddling 0xFFFF -> #GP (INT 13) on 286!
    ] + _epi())
    # Real-Mode #DE return IP points to faulting DIV instruction (NOT next IP!)
    sb.add_thunk("thk_286_de_ip_h", [
        "\tpush\tbp", "\tmov\tbp, sp",
        "\tmov\tax, [bp+2]",            # saved IP on stack!
        "\tmov\tword ptr [bp+2], offset .Lde_ip_ret",
        "\tpop\tbp", "\tiret",
    ])
    sb.add_thunk("thk_286_de_ip", _pro() + [
        "\tpush\tes",
        "\txor\tax, ax", "\tmov\tes, ax",
        "\tmov\tcx, es:[0]",            # save IVT[0] offset
        "\tmov\tword ptr es:[0], offset thk_286_de_ip_h",
        "\tmov\tax, 1", "\txor\tdx, dx", "\txor\tbx, bx",
        ".Lde_fault_pc:",
        "\tdiv\tbx",                    # must push IP == .Lde_fault_pc on 286!
        ".Lde_ip_ret:",
        "\tmov\tes:[0], cx",            # restore IVT[0]
        "\tpop\tes",
        "\tsub\tax, offset .Lde_fault_pc",  # 0 on 80286!
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())

    c286rm_cases.append(_case("thk_286_rm_gp_ffff", "cpu.286_rm.limits_de.gp_ffff", "x86_16.inst.286_rm",
                              _enc_op("mov ax, [bx]"), exp0=13, exp_trap=OG_TRAP_PRIV))
    c286rm_cases.append(_case("thk_286_de_ip", "cpu.286_rm.limits_de.de_fault_ip", "x86_16.inst.286_rm",
                              _enc_op("div bx"), exp0=0))

    sb.add_group("cpu.286_rm", CAP_X86_8086 | CAP_X86_286 | CAP_X86_TRAPS, 0, 1, c286rm_cases)

    # =========================================================================
    # 12. cpu.286_pm — FULL INTEL 80286 PROTECTED MODE (must be LAST group!)
    # =========================================================================
    pm_cases: list[dict] = []

    # 12a. Enter 80286 Protected Mode + verify PE=1, LMSW cannot clear PE, SLDT, STR, TSS busy bit!
    sb.add_thunk("thk_286_pm_enter", _pro() + [
        "\tcall\tog_enter_286_pm",
        "\t/* Attempt to clear PE via LMSW -> MUST stay 1 on 80286! */",
        "\tsmsw\tax",
        "\tand\tax, 0xfffe",
        "\tlmsw\tax",
        "\tsmsw\tax",
        "\tand\tax, 1",                 # bit 0 = 1 (PE stuck on!)
        "\tsldt\tbx",                   # must be 0x0030
        "\tcmp\tbx, 0x0030", "\tjne\t1f", "\tor\tax, 2",
        "1:\tstr\tbx",                  # must be 0x0038
        "\tcmp\tbx, 0x0038", "\tjne\t2f", "\tor\tax, 4",
        "2:\t/* Check TSS descriptor 0x38 type changed from 0x81 (avail) -> 0x83 (busy)! */",
        "\tmov\tbx, 0x0060",            # GDT/tables RW window (phys 0x30000)
        "\tmov\tes, bx",
        "\tmov\tbl, es:[0x38+5]",
        "\tmov\tcx, ds", "\tmov\tes, cx",
        "\tcmp\tbl, 0x83", "\tjne\t3f", "\tor\tax, 8",
        "3:\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    pm_cases.append(_case("thk_286_pm_enter", "cpu.286_pm.enter_sys.pe_sldt_str_tss", "x86_16.inst.286_pm_desc",
                          _enc_op("lmsw ax"), exp0=0x000f))

    # 12b. LAR & LSL (valid GDT RW, LDT RW, Call Gate, invalid/null)
    sb.add_thunk("thk_286_pm_lar", _pro() + [
        "\tmov\tbx, [si+0]",            # selector
        "\tmov\tax, 0xdead",
        "\tlar\tax, bx",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0040",  # ZF=0x40 if valid
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_286_pm_lsl", _pro() + [
        "\tmov\tbx, [si+0]",
        "\tmov\tax, 0xdead",
        "\tlsl\tax, bx",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0040",
    ] + _ret_u32("ax", "dx") + _epi())

    # 0x18: access=0x92 -> LAR returns 0x9200, ZF=1; LSL returns 0x00ff, ZF=1
    pm_cases.append(_case("thk_286_pm_lar", "cpu.286_pm.lar_lsl.lar_rw", "x86_16.inst.286_pm_desc",
                          _enc_op("lar ax, bx"), in0=0x0018, exp0=(FL_ZF << 16) | 0x9200))
    pm_cases.append(_case("thk_286_pm_lar", "cpu.286_pm.lar_lsl.lar_null", "x86_16.inst.286_pm_desc",
                          _enc_op("lar ax, bx"), in0=0x0000, exp0=0xdead))
    pm_cases.append(_case("thk_286_pm_lsl", "cpu.286_pm.lar_lsl.lsl_gdt", "x86_16.inst.286_pm_desc",
                          _enc_op("lsl ax, bx"), in0=0x0018, exp0=(FL_ZF << 16) | 0x00ff))
    pm_cases.append(_case("thk_286_pm_lsl", "cpu.286_pm.lar_lsl.lsl_ldt", "x86_16.inst.286_pm_desc",
                          _enc_op("lsl ax, bx"), in0=0x0004, exp0=(FL_ZF << 16) | 0x01ff))
    pm_cases.append(_case("thk_286_pm_lsl", "cpu.286_pm.lar_lsl.lsl_gate_fail", "x86_16.inst.286_pm_desc",
                          _enc_op("lsl ax, bx"), in0=0x0050, exp0=0xdead))  # Call gate has no limit -> ZF=0!

    # 12c. VERR / VERW / ARPL
    sb.add_thunk("thk_286_pm_ver", _pro() + [
        "\tmov\tbx, [si+0]",
        "\txor\tax, ax",
        "\tverr\tbx", "\tjnz\t1f", "\tor\tax, 1",
        "1:\tverw\tbx", "\tjnz\t2f", "\tor\tax, 2",
        "2:\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    pm_cases.append(_case("thk_286_pm_ver", "cpu.286_pm.ver_arpl.ver_rw", "x86_16.inst.286_pm_desc",
                          _enc_op("verr bx"), in0=0x0018, exp0=3))   # readable & writable
    pm_cases.append(_case("thk_286_pm_ver", "cpu.286_pm.ver_arpl.ver_ro", "x86_16.inst.286_pm_desc",
                          _enc_op("verw bx"), in0=0x0020, exp0=1))   # readable, NOT writable
    pm_cases.append(_case("thk_286_pm_ver", "cpu.286_pm.ver_arpl.ver_code", "x86_16.inst.286_pm_desc",
                          _enc_op("verr bx"), in0=0x0008, exp0=1))   # code readable, NOT writable
    # VERR/VERW deliberately ignore the Present bit (Intel 80286 PRM 8-127): P=0 RW data -> readable & writable!
    pm_cases.append(_case("thk_286_pm_ver", "cpu.286_pm.ver_arpl.ver_np", "x86_16.inst.286_pm_desc",
                          _enc_op("verr bx"), in0=0x0028, exp0=3))
    pm_cases.append(_case("thk_286_pm_ver", "cpu.286_pm.ver_arpl.ver_sys", "x86_16.inst.286_pm_desc",
                          _enc_op("verr bx"), in0=0x0050, exp0=0))   # system descriptor (Call Gate) -> neither

    sb.add_thunk("thk_286_pm_arpl", _pro() + [
        "\tmov\tax, [si+0]",
        "\tmov\tbx, [si+8]",
        "\tarpl\tax, bx",
        "\tpushf", "\tpop\tdx", "\tand\tdx, 0x0040",
    ] + _ret_u32("ax", "dx") + _epi())
    pm_cases.append(_case("thk_286_pm_arpl", "cpu.286_pm.ver_arpl.arpl_adj", "x86_16.inst.286_pm_desc",
                          _enc_op("arpl ax, bx"), in0=0x0018, in1=0x0003, exp0=(FL_ZF << 16) | 0x001b))
    pm_cases.append(_case("thk_286_pm_arpl", "cpu.286_pm.ver_arpl.arpl_same", "x86_16.inst.286_pm_desc",
                          _enc_op("arpl ax, bx"), in0=0x001b, in1=0x0001, exp0=0x001b))

    # 12d. LDT segment read/write + Expand-Down valid offset + PM FLAGS IOPL/NT writable at CPL=0!
    sb.add_thunk("thk_286_pm_ldt_flags", _pro() + [
        "\tmov\tax, 0x0004", "\tmov\tes, ax",    # LDT[0] limit 0x01FF
        "\tmov\tbyte ptr es:[0x01ff], 0x5a",
        "\tmov\tbl, es:[0x01ff]",
        "\tmov\tax, 0x0058", "\tmov\tes, ax",    # Expand-Down limit 0x00FF (valid >= 0x0100!)
        "\tmov\tbyte ptr es:[0x0100], 0xa5",
        "\tmov\tbh, es:[0x0100]",                # bx = 0xa55a
        "\tmov\tax, ds", "\tmov\tes, ax",
        "\t/* In 286 Protected Mode at CPL=0, IOPL (bits 12-13) and NT (bit 14) ARE writable! */",
        "\tpushf",
        "\tmov\tax, 0x7000", "\tpush\tax", "\tpopf",
        "\tpushf", "\tpop\tdx",
        "\tpopf",
        "\tand\tdx, 0xf000",                     # 0x7000 (bit 15 stays 0!)
    ] + _ret_u32("bx", "dx") + _epi())
    pm_cases.append(_case("thk_286_pm_ldt_flags", "cpu.286_pm.ldt_flags.0", "x86_16.inst.286_pm_desc",
                          _enc_op("popf"), exp0=(0x7000 << 16) | 0xa55a))

    # 12e. Protected-Mode protection faults (#GP, #NP, #SS)
    sb.add_thunk("thk_286_pm_gp_lim", _pro() + [
        "\tmov\tax, 0x0018", "\tmov\tes, ax",    # limit 0x00FF
        "\tmov\tal, es:[0x0100]",                # past limit -> #GP(0) (INT 13)!
    ] + _epi())
    sb.add_thunk("thk_286_pm_gp_ro", _pro() + [
        "\tmov\tax, 0x0020", "\tmov\tes, ax",    # Read-Only data!
        "\tmov\tbyte ptr es:[0], 0x11",          # write to RO -> #GP(0) (INT 13)!
    ] + _epi())
    sb.add_thunk("thk_286_pm_gp_null", _pro() + [
        "\txor\tax, ax", "\tmov\tes, ax",        # Null selector allowed in ES...
        "\tmov\tal, es:[0]",                     # ...deref traps #GP(0) (INT 13)!
    ] + _epi())
    sb.add_thunk("thk_286_pm_gp_edown", _pro() + [
        "\tmov\tax, 0x0058", "\tmov\tes, ax",    # Expand-Down limit 0x00FF
        "\tmov\tal, es:[0x00ff]",                # <= limit -> #GP(0) (INT 13)!
    ] + _epi())
    sb.add_thunk("thk_286_pm_np", _pro() + [
        "\tmov\tax, 0x0028", "\tmov\tes, ax",    # Not-Present -> #NP(0x0028) (INT 11)!
    ] + _epi())
    sb.add_thunk("thk_286_pm_ss_np", _pro() + [
        "\tmov\tax, 0x0028", "\tmov\tss, ax",    # Not-Present stack -> #SS(0x0028) (INT 12)!
    ] + _epi())

    pm_cases.append(_case("thk_286_pm_gp_lim", "cpu.286_pm.faults.gp_limit", "x86_16.inst.286_pm_prot",
                          _enc_op("mov al, es:[0x0100]"), exp0=13, exp_trap=OG_TRAP_PRIV))
    pm_cases.append(_case("thk_286_pm_gp_ro", "cpu.286_pm.faults.gp_ro", "x86_16.inst.286_pm_prot",
                          _enc_op("mov byte ptr es:[0], 0x11"), exp0=13, exp_trap=OG_TRAP_PRIV))
    pm_cases.append(_case("thk_286_pm_gp_null", "cpu.286_pm.faults.gp_null", "x86_16.inst.286_pm_prot",
                          _enc_op("mov al, es:[0]"), exp0=13, exp_trap=OG_TRAP_PRIV))
    pm_cases.append(_case("thk_286_pm_gp_edown", "cpu.286_pm.faults.gp_expdown", "x86_16.inst.286_pm_prot",
                          _enc_op("mov al, es:[0x00ff]"), exp0=13, exp_trap=OG_TRAP_PRIV))
    pm_cases.append(_case("thk_286_pm_np", "cpu.286_pm.faults.np_seg", "x86_16.inst.286_pm_prot",
                          _enc_op("mov es, ax"), exp0=11, exp_trap=OG_TRAP_MEM))
    pm_cases.append(_case("thk_286_pm_ss_np", "cpu.286_pm.faults.ss_np", "x86_16.inst.286_pm_prot",
                          _enc_op("mov ss, ax"), exp0=12, exp_trap=OG_TRAP_MEM))

    # 12f. Ring-0 -> Ring-3 IRET: (1) Ring-3 `CLI` traps #GP(0) via TSS stack switch;
    #      (2) Ring-3 calls 286 Call Gate 0x0053:0x0000 -> returns cleanly to Ring-0!
    sb.add_thunk("thk_286_r3_cli", _pro() + [
        "\tmov\tax, 0x004b", "\tmov\tds, ax", "\tmov\tes, ax",
        "\tpush\tax",                   # Ring-3 SS = 0x004B (DPL=3, RPL=3)
        "\tmov\tax, 0xdf00", "\tpush\tax",   # Ring-3 SP
        "\tmov\tax, 0x0002", "\tpush\tax",   # FLAGS (IOPL=0, IF=0)
        "\tmov\tax, 0x0043", "\tpush\tax",   # Ring-3 CS = 0x0043 (DPL=3, RPL=3)
        "\tmov\tax, offset .Lr3_cli_code", "\tpush\tax",
        "\tiret",
        ".Lr3_cli_code:",
        "\tcli",                        # CPL=3 > IOPL=0 -> #GP(0) (INT 13) via TSS!
    ] + _epi())

    sb.add_thunk("thk_286_r3_gate", _pro() + [
        "\tmov\t[_og_r3_ret_ss], ss",
        "\tmov\t[_og_r3_ret_sp], sp",
        "\tmov\t[_og_r3_ret_bp], bp",
        "\tmov\tword ptr [_og_r3_ret_ip], offset .Lr3_gate_back",
        "\tmov\tax, 0x004b", "\tmov\tds, ax", "\tmov\tes, ax",
        "\tpush\tax",                   # Ring-3 SS
        "\tmov\tax, 0xdf00", "\tpush\tax",
        "\tmov\tax, 0x0002", "\tpush\tax",
        "\tmov\tax, 0x0043", "\tpush\tax",   # Ring-3 CS
        "\tmov\tax, offset .Lr3_call_code", "\tpush\tax",
        "\tiret",
        ".Lr3_call_code:",
        "\tcall\t0x0053:0x0000",        # 286 Call Gate -> Ring-0 _pm_ring0_gate!
        ".Lr3_gate_back:",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())

    pm_cases.append(_case("thk_286_r3_cli", "cpu.286_pm.ring3_gate.cli_gp", "x86_16.inst.286_pm_prot",
                          _enc_op("cli"), exp0=13, exp_trap=OG_TRAP_PRIV))
    pm_cases.append(_case("thk_286_r3_gate", "cpu.286_pm.ring3_gate.call_gate", "x86_16.inst.286_pm_prot",
                          _enc_op("call 0x0053:0x0000"), exp0=0x2860))

    # 12g. 80286 Hardware Task Switch (CALL TSS 0x0070, NT=1, Back-Link, IRET return, CALL Task Gate 0x0078)
    sb.add_thunk("thk_286_task_switch", _pro() + [
        "\tmov\tax, 0x0060", "\tmov\tes, ax",    # GDT/TSS RW window (phys 0x30000)
        "\tmov\tword ptr es:[0x1300+0x0e], offset .Lts2_entry",  # TSS2.IP
        "\tmov\tword ptr es:[0x1300+0x10], 0x0002",              # TSS2.FLAGS
        "\tmov\tword ptr es:[0x1300+0x12], 0x1234",              # TSS2.AX
        "\tmov\tword ptr es:[0x1300+0x1a], 0xe800",              # TSS2.SP
        "\tmov\tword ptr es:[0x1300+0x22], 0x0060",              # TSS2.ES (tables window)
        "\tmov\tword ptr es:[0x1300+0x24], 0x0008",              # TSS2.CS
        "\tmov\tword ptr es:[0x1300+0x26], 0x0010",              # TSS2.SS
        "\tmov\tword ptr es:[0x1300+0x28], 0x0010",              # TSS2.DS
        "\tmov\tword ptr es:[0x1300+0x2a], 0x0030",              # TSS2.LDT
        "\tmov\tword ptr es:[0x1340], 0",                        # task2 mask
        "\tmov\tword ptr es:[0x1342], 0",                        # task2 count
        "\tmov\tbyte ptr es:[0x70+5], 0x81",                     # ensure TSS2 available
        "\tmov\tax, ds", "\tmov\tes, ax",
        "\tcall\t0x0070:0x0000",                                 # 1) direct TSS task switch!
        "\txor\tdx, dx",
        "\tstr\tbx",
        "\tcmp\tbx, 0x0038", "\tjne\t1f", "\tor\tdx, 0x10",      # TR restored to 0x0038
        "1:\tmov\tax, 0x0060", "\tmov\tes, ax",
        "\tmov\tbl, es:[0x70+5]",
        "\tcmp\tbl, 0x81", "\tjne\t2f", "\tor\tdx, 0x20",        # TSS2 busy bit cleared by IRET!
        "2:\tmov\tax, ds", "\tmov\tes, ax",
        "\tpush\tdx",
        "\tcall\t0x0078:0x0000",                                 # 2) Task Gate switch!
        "\tpop\tdx",
        "\tstr\tbx",
        "\tcmp\tbx, 0x0038", "\tjne\t3f", "\tor\tdx, 0x40",
        "3:\tmov\tax, 0x0060", "\tmov\tes, ax",
        "\tcmp\tword ptr es:[0x1342], 2", "\tjne\t4f", "\tor\tdx, 0x80",
        "4:\tor\tdx, es:[0x1340]",                               # combine with task2's 0x000f -> 0x00ff!
        "\tmov\tax, ds", "\tmov\tes, ax",
        "\tmov\tax, dx", "\txor\tdx, dx",
        "\tjmp\t.Lts2_done",
        ".Lts2_entry:",
        "\txor\tdx, dx",
        "\tcmp\tax, 0x1234", "\tjne\t5f", "\tor\tdx, 1",         # TSS2.AX loaded
        "5:\tstr\tbx",
        "\tcmp\tbx, 0x0070", "\tjne\t6f", "\tor\tdx, 2",         # TR == 0x0070
        "6:\tpushf", "\tpop\tcx",
        "\ttest\tcx, 0x4000", "\tjz\t7f", "\tor\tdx, 4",         # FLAGS.NT == 1
        "7:\tcmp\tword ptr es:[0x1300], 0x0038", "\tjne\t8f", "\tor\tdx, 8",  # Back-Link == 0x0038
        "8:\tmov\tes:[0x1340], dx",
        "\tinc\tword ptr es:[0x1342]",
        "\tmov\tax, 0x1234",
        "\tiret",                                                # nested task return (NT=1)!
        "\tjmp\t.Lts2_entry",                                    # re-entry point for Task Gate call!
        ".Lts2_done:",
    ] + _ret_u32("ax", "dx") + _epi())

    pm_cases.append(_case("thk_286_task_switch", "cpu.286_pm.task_switch.tss_gate_iret", "x86_16.inst.286_task_switch",
                          _enc_op("call 0x0070:0x0000"), exp0=0x00ff))

    sb.add_group("cpu.286_pm", CAP_X86_8086 | CAP_X86_286 | CAP_X86_286_PM | CAP_X86_TRAPS,
                 0, 1, pm_cases)

    # =========================================================================
    # 13. guard.* — Cross-Generation Repurposed, Ignored, and Must-Trap Checks
    # =========================================================================
    # 13a. Repurposed 0x64: 8086/8088 hardware alias of JE (0x74) vs 80186/80286 #UD (INT 6)
    sb.add_thunk("thk_g_op64_8086", _pro() + [
        "\txor\tax, ax",                 # ZF = 1
        "\t.byte\t0x64, 0x02",          # 8086/8088: JE +2 (skips 2-byte mov al, 0x11)
        "\t.byte\t0xb0, 0x11",          # mov al, 0x11
        "\tor\tal, 0x22",               # 0x22 if jumped, 0x33 if not
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())
    sb.add_thunk("thk_g_op64_ud", _pro() + [
        "\t.byte\t0x64, 0x00",          # 0x64 invalid on 80186/80286 (FS: added in 386) -> #UD (INT 6); disp=0 safe if mis-aliased to JE
    ] + _epi())

    # 13b. Repurposed 0xD6: Intel 8086/186/286 SALC (AL=-CF=0xFF) vs NEC V20/V30 XLAT alias (AL=[BX]=0x5A)
    sb.add_thunk("thk_g_opd6", _pro() + [
        "\tmov\tbx, [di + 40]",         # scratch
        "\tmov\tbyte ptr [bx], 0x5a",
        "\txor\tax, ax",
        "\tstc",                        # CF = 1
        "\t.byte\t0xd6",
        "\txor\tah, ah",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())

    # 13c. Must-trap 80286 instructions (0x0F escape) on 80186
    sb.add_thunk("thk_g_286_smsw", _pro() + ["\t.byte\t0x0f, 0x01, 0xe0"] + _epi())
    sb.add_thunk("thk_g_286_sldt", _pro() + ["\t.byte\t0x0f, 0x00, 0xc0"] + _epi())

    # 13d. Ignored / NOP 80287 opcode on 8087: FSETPM (0xDB 0xE4) silently ignored without trapping!
    sb.add_thunk("thk_g_8087_fsetpm", _pro() + [
        "\tmov\tbx, [di + 40]",
        "\tfninit",
        "\t.byte\t0xdb, 0xe4",          # FSETPM: ignored NOP on 8087
        "\tfnstcw\tword ptr [bx]",
        "\tmov\tax, [bx]",
        "\txor\tdx, dx",
    ] + _ret_u32("ax", "dx") + _epi())

    sb.add_group("guard.x86_8086", CAP_X86_8086, CAP_X86_186, 0, [
        _case("thk_g_op64_8086", "guard.x86_8086.op64_je_alias", "x86_16.behav.gen_quirks",
              0x6402, exp0=0x0022),
    ])
    sb.add_group("guard.x86_intel_d6", CAP_X86_8086, CAP_X86_NECV, 0, [
        _case("thk_g_opd6", "guard.x86_intel_d6.salc", "x86_16.behav.gen_quirks",
              0xd6, exp0=0x00ff),
    ])
    sb.add_group("guard.x86_necv_d6", CAP_X86_8086 | CAP_X86_NECV, 0, 0, [
        _case("thk_g_opd6", "guard.x86_necv_d6.xlat_alias", "x86_16.behav.gen_quirks",
              0xd6, exp0=0x005a),
    ])
    sb.add_group("guard.x86_186_ud", CAP_X86_8086 | CAP_X86_186 | CAP_X86_TRAPS, CAP_X86_NECV, 0, [
        _case("thk_g_op64_ud", "guard.x86_186_ud.op64_ud", "x86_16.behav.gen_quirks",
              0x6490, exp0=6, exp_trap=OG_TRAP_ILLEGAL),
    ])
    sb.add_group("guard.x86_no_286", CAP_X86_8086 | CAP_X86_186 | CAP_X86_TRAPS, CAP_X86_286 | CAP_X86_NECV, 0, [
        _case("thk_g_286_smsw", "guard.x86_no_286.smsw_ud", "x86_16.behav.gen_quirks",
              0x0f01e0, exp0=6, exp_trap=OG_TRAP_ILLEGAL),
        _case("thk_g_286_sldt", "guard.x86_no_286.sldt_ud", "x86_16.behav.gen_quirks",
              0x0f00c0, exp0=6, exp_trap=OG_TRAP_ILLEGAL),
    ])
    sb.add_group("guard.x86_8087_nop", CAP_X86_8086 | CAP_X86_FPU, CAP_X86_287, 0, [
        _case("thk_g_8087_fsetpm", "guard.x86_8087_nop.fsetpm_ignored", "x86_16.behav.gen_quirks",
              0xdbe4, exp0=0x037f),
    ])

    cov = load_coverage("x86_16")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "x86_16",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
