"""
DEC PDP-11 (KA11 11/20 through J-11 11/94, LSI-11, T-11, K1801VM1/VM2)
instruction set & behavior test suite generator for opcode-gym (MIT License).

Grounded in DEC PDP-11 Architecture Handbook (EB-23657-18, 1983) and
J-11 Programmer's Reference Manual (Jan 1982).
"""

from __future__ import annotations

import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import MASK32, MASK64, sext
MASK16 = 0xffff
from tools.asm.pdp11 import PDP11Assembler
from tools.coverage import compute_counts, load_coverage

# Capability bits (matching rt/pdp11/rt_standalone.S)
CAP_PDP11_BASE = 1 << 0
CAP_PDP11_LEIS = 1 << 1
CAP_PDP11_MARK = 1 << 2
CAP_PDP11_EIS = 1 << 3
CAP_PDP11_MXPS = 1 << 4
CAP_PDP11_MFPT = 1 << 5
CAP_PDP11_SPL = 1 << 6
CAP_PDP11_FIS = 1 << 7
CAP_PDP11_FP11 = 1 << 8
CAP_PDP11_TRAPS = 1 << 9
CAP_PDP11_ODD_TRAP = 1 << 10

# Appendix B Family Quirk bits
QUIRK_MOV_RN_INC_NEW = 1 << 0
QUIRK_JMP_RN_VEC4 = 1 << 1
QUIRK_SWAB_KEEPS_V = 1 << 2
QUIRK_JMP_INC_NEW = 1 << 3

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_UNALIGN = 3
OG_TRAP_MEM = 5
OG_TRAP_OTHER = 7


def _enc(insn: str) -> int:
    a = PDP11Assembler()
    a.add_source(".text\n\t" + insn + "\n")
    img = a.assemble()
    return struct.unpack_from("<H", img.data, 0)[0]


def _case(
    fn: str,
    cid: str,
    spec: str,
    opcode: int,
    in0: int = 0,
    in1: int = 0,
    in2: int = 0,
    exp0: int = 0,
    exp_trap: int = OG_TRAP_NONE,
    quirk_mask: int = 0,
    quirk_exp0: int = 0,
) -> dict:
    return {
        "fn": fn,
        "id": cid,
        "spec": spec,
        "opcode": opcode & MASK16,
        "in0": in0 & MASK64,
        "in1": in1 & MASK64,
        "in2": in2 & MASK64,
        "exp0": exp0 & MASK64,
        "exp_trap": exp_trap,
        "quirk_mask": quirk_mask,
        "quirk_exp0": quirk_exp0 & MASK64,
    }


def _pack_res_nzvc(val16: int, n: int, z: int, v: int, c: int) -> int:
    """Pack (flags << 16) | val16 into uint64_t (flags = N:8, Z:4, V:2, C:1)."""
    nzvc = ((n & 1) << 3) | ((z & 1) << 2) | ((v & 1) << 1) | (c & 1)
    return (nzvc << 16) | (val16 & MASK16)


def _nz(val: int, bits: int) -> tuple[int, int]:
    mask = (1 << bits) - 1
    v = val & mask
    return (1 if (v >> (bits - 1)) & 1 else 0), (1 if v == 0 else 0)


def _dec_f32_words(val: float) -> tuple[int, int]:
    """Encode Python float as DEC PDP-11 F-float (hi16, lo16):
    sign(1) | exp_bias_128(8) | frac(23), hidden bit = 0.5 * 2^e."""
    if val == 0.0:
        return (0, 0)
    # Convert via IEEE-754 single: DEC F-float has same layout except exponent bias
    # is +2 relative to IEEE-754 (IEEE 1.0 = 0x3f800000, DEC 1.0 = 0x40800000)!
    ieee = struct.unpack("<I", struct.pack("<f", val))[0]
    dec = (ieee & 0x807fffff) | ((((ieee >> 23) & 0xff) + 2) << 23)
    return (dec >> 16) & 0xffff, dec & 0xffff


class PDP11SuiteBuilder:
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

    def add_thunk(self, name: str, body: list[str]) -> None:
        if name not in self.thunks:
            self.thunks[name] = body

    def add_group(
        self, name: str, req_caps: int, excl_caps: int, flags: int, cases: list[dict]
    ) -> None:
        self.intern(name)
        for c in cases:
            self.intern(c["id"])
            self.intern(c["spec"])
            self.all_specs.add(c["spec"])
            self.all_ids.add(c["id"])
        self.groups.append({
            "name": name,
            "req_caps": req_caps,
            "excl_caps": excl_caps,
            "flags": flags,
            "cases": cases,
        })

    def emit_asm(self, cov_counts: dict[str, int]) -> str:
        arch_lbl = self.intern("pdp11")
        lines = [
            "/* Auto-generated DEC PDP-11 test suite (MIT License). */",
            ".text",
            ".align 1",
            # Shared helper: capture current N/Z/V/C into r3 (bits 3..0 = N,Z,V,C)
            # without requiring MFPS (works on pure 11/20!). Preserves r0,r1,r2,r4,r5.
            "_pdp_get_nzvc:",
            "\tmov\t#0, r3",           # Wait: MOV clears V and changes N,Z!
            # Capture flags purely by branching FIRST (branches don't touch ANY flag!):
        ]
        # Replace _pdp_get_nzvc cleanly: branches NEVER alter N/Z/V/C!
        lines = [
            "/* Auto-generated DEC PDP-11 test suite (MIT License). */",
            ".text",
            ".align 1",
            # _pdp_get_nzvc: returns r3 = (N<<3)|(Z<<2)|(V<<1)|C using ONLY branches!
            # Pure base 11/20 (no MFPS needed). Preserves r0, r1, r2, r4, r5.
            "_pdp_get_nzvc:",
            "\tbmi\t.Lg_n1",
            "\tbeq\t.Lg_n0z1",
            "\tbvs\t.Lg_n0z0v1",
            "\tbcs\t.Lg_0001",
            "\tmov\t#0, r3", "\trts\tpc",
            ".Lg_0001:", "\tmov\t#1, r3", "\trts\tpc",
            ".Lg_n0z0v1:",
            "\tbcs\t.Lg_0011",
            "\tmov\t#2, r3", "\trts\tpc",
            ".Lg_0011:", "\tmov\t#3, r3", "\trts\tpc",
            ".Lg_n0z1:",
            "\tbvs\t.Lg_n0z1v1",
            "\tbcs\t.Lg_0101",
            "\tmov\t#4, r3", "\trts\tpc",
            ".Lg_0101:", "\tmov\t#5, r3", "\trts\tpc",
            ".Lg_n0z1v1:",
            "\tbcs\t.Lg_0111",
            "\tmov\t#6, r3", "\trts\tpc",
            ".Lg_0111:", "\tmov\t#7, r3", "\trts\tpc",
            ".Lg_n1:",
            "\tbeq\t.Lg_n1z1",
            "\tbvs\t.Lg_n1z0v1",
            "\tbcs\t.Lg_1001",
            "\tmov\t#8, r3", "\trts\tpc",
            ".Lg_1001:", "\tmov\t#9, r3", "\trts\tpc",
            ".Lg_n1z0v1:",
            "\tbcs\t.Lg_1011",
            "\tmov\t#10, r3", "\trts\tpc",
            ".Lg_1011:", "\tmov\t#11, r3", "\trts\tpc",
            ".Lg_n1z1:",
            "\tbvs\t.Lg_n1z1v1",
            "\tbcs\t.Lg_1101",
            "\tmov\t#12, r3", "\trts\tpc",
            ".Lg_1101:", "\tmov\t#13, r3", "\trts\tpc",
            ".Lg_n1z1v1:",
            "\tbcs\t.Lg_1111",
            "\tmov\t#14, r3", "\trts\tpc",
            ".Lg_1111:", "\tmov\t#15, r3", "\trts\tpc",
            "",
            # _pdp_ret_u32: store (r0=lo16, r3=hi16) into ctx->out0 (ctx at r2), zero hi32
            "_pdp_ret_u32:",
            "\tmov\tr0, 24(r2)",
            "\tmov\tr3, 26(r2)",
            "\tclr\t28(r2)",
            "\tclr\t30(r2)",
            "\trts\tpc",
            "",
        ]
        for name, body in self.thunks.items():
            lines.append(".align 1")
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 1")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        # struct og_case (ptr_size = 2): 8 u64s (64B) + 3 ptrs (6B) + 2B pad = 72 bytes!
        # Wait: verify minicc struct alignment for struct og_case when ptr_size == 2!
        # Struct alignment is max(field align) = 8 (uint64_t), so sizeof(struct og_case)
        # = round_up(64 + 6, 8) = 72 bytes!
        for gi, g in enumerate(self.groups):
            lines.append(".align 1")
            lines.append(f"og_cases_{gi}:")
            for c in g["cases"]:
                lines.append(
                    f"\t.quad 0x{c['in0']:016x}, 0x{c['in1']:016x}, "
                    f"0x{c['in2']:016x}, 0x{c['exp0']:016x}"
                )
                lines.append(
                    f"\t.quad {c['exp_trap']}, 0x{c['quirk_mask']:016x}, "
                    f"0x{c['quirk_exp0']:016x}, 0x{c['opcode']:04x}"
                )
                lines.append(
                    f"\t.word {c['fn']}, {self.strings[c['id']]}, {self.strings[c['spec']]}, 0"
                )
            lines.append("")

        # struct og_group (ptr_size = 2): 4 u64s (32B) + 2 ptrs (4B) + 4B pad = 40 bytes!
        lines.append(".align 1")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.word {self.strings[g['name']]}, og_cases_{gi}, 0, 0")
        lines.append("")

        # struct og_suite (ptr_size = 2): 5 u64s (40B) + 2 ptrs (4B) + 4B pad = 48 bytes!
        lines.append(".align 1")
        lines.append(".globl og_pdp11_suite")
        lines.append("og_pdp11_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.word {arch_lbl}, og_groups, 0, 0")
        lines.append("")
        return "\n".join(lines) + "\n"


def build_pdp11_suite() -> tuple[str, dict]:
    sb = PDP11SuiteBuilder()

    # =========================================================================
    # 1. base.addr_modes — All 8 PDP-11 modes, byte vs word autoinc/dec, SP=2!
    # =========================================================================
    am_cases: list[dict] = []

    # Test modes 1..7 on scratch memory: (r0), (r0)+, @(r0)+, -(r0), @-(r0), X(r0), @X(r0)
    sb.add_thunk("thk_am_all8", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",            # r0 = scratch
        "\tmov\t#0x1111, (r0)",        # scratch+0 = 0x1111
        "\tmov\t#0x2222, 2(r0)",       # scratch+2 = 0x2222
        "\tmov\tr0, 4(r0)",             # scratch+4 = &scratch[0]
        "\tadd\t#2, 4(r0)",             # scratch+4 = &scratch[2]
        "\tmov\tr0, 6(r0)",             # scratch+6 = &scratch[0]
        # Mode 2 (r1)+ & Mode 3 @(r1)+ & Mode 4 -(r1) & Mode 5 @-(r1) & Mode 6/7
        "\tmov\tr0, r1",
        "\tmov\t(r1)+, r3",             # mode 2: r3 = 0x1111, r1 = scratch+2
        "\tadd\t(r1)+, r3",             # mode 2: r3 = 0x3333, r1 = scratch+4
        "\tadd\t@(r1)+, r3",            # mode 3: *(scratch+4) = scratch+2 -> 0x2222 -> r3 = 0x5555, r1 = scratch+6
        "\tadd\t@-(r1), r3",            # mode 5: r1=scratch+4 -> *(scratch+4)=scratch+2 -> 0x2222 -> r3 = 0x7777
        "\tadd\t-(r1), r3",             # mode 4: r1=scratch+2 -> 0x2222 -> r3 = 0x9999
        "\tadd\t-2(r1), r3",            # mode 6: scratch+0 -> 0x1111 -> r3 = 0xaaaa
        "\tadd\t@4(r1), r3",            # mode 7: *(scratch+6)=scratch+0 -> 0x1111 -> r3 = 0xbbbb
        "\tmov\tr3, r0",
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    am_cases.append(_case("thk_am_all8", "base.addr_modes.all8.0", "pdp11.inst.addr_modes",
                          _enc("add @(r1)+, r3"), exp0=0xbbbb))

    # Byte autoinc/dec steps by 1 on r0..r5, ALWAYS steps by 2 on SP (r6)!
    sb.add_thunk("thk_am_byte_step", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",
        "\tmov\t#0x3412, (r0)",        # byte[0]=0x12, byte[1]=0x34
        "\tmov\tr0, r1",
        "\tmovb\t(r1)+, r3",            # r3 = 0x0012, r1 = r0 + 1!
        "\tsub\tr0, r1",                # r1 MUST be 1!
        "\tmov\tsp, r0",
        "\tmovb\t#0x5a, -(sp)",         # SP MUST decrement by 2 (NOT 1!)
        "\tsub\tsp, r0",                # r0 MUST be 2!
        "\tmovb\t(sp)+, r3",            # SP MUST increment by 2 back to original!
        "\tbic\t#0xff00, r3",           # r3 = 0x005a
        "\tadd\tr1, r3",                # 0x5b
        "\tmov\tr3, 24(r2)",
        "\tmov\tr0, 26(r2)",            # hi16 = 2
        "\tclr\t28(r2)", "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    am_cases.append(_case("thk_am_byte_step", "base.addr_modes.byte_sp2.0", "pdp11.inst.addr_modes",
                          _enc("movb -(sp), r3"), exp0=(2 << 16) | 0x005b))
    sb.add_group("base.addr_modes", CAP_PDP11_BASE, 0, 0, am_cases)

    # =========================================================================
    # 2. base.alu — MOV/MOVB, ADD, SUB, CMP/CMPB, INC/DEC/NEG/COM/CLR/TST, ADC/SBC
    # =========================================================================
    alu_cases: list[dict] = []

    # MOVB sign-extension into register + C preservation
    sb.add_thunk("thk_alu_movb_reg", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",
        "\tsec",                        # C=1 must be preserved by MOVB!
        "\tmovb\tr1, r0",
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    for idx, bval in enumerate([0x00, 0x7f, 0x80, 0xff]):
        se = sext(bval, 8) & MASK16
        n, z = _nz(bval, 8)
        alu_cases.append(_case(
            "thk_alu_movb_reg", f"base.alu.movb_sext.{idx}", "pdp11.inst.alu",
            _enc("movb r1, r0"), in0=bval, exp0=_pack_res_nzvc(se, n, z, 0, 1),
        ))

    # ADD (r1 + r0 -> r0) & SUB (r0 - r1 -> r0)
    sb.add_thunk("thk_alu_add", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",
        "\tmov\t8(r2), r0",
        "\tadd\tr1, r0",
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    for idx, (a, b) in enumerate([
        (0x0000, 0x0000),
        (0x7fff, 0x0001),
        (0xffff, 0x0001),
        (0x8000, 0x8000),
        (0x1234, 0x5678),
    ]):
        full = a + b
        res = full & MASK16
        n, z = _nz(res, 16)
        sa, sb_, sr = (a >> 15) & 1, (b >> 15) & 1, (res >> 15) & 1
        v = 1 if (sa == sb_ and sa != sr) else 0
        c = 1 if full > 0xffff else 0
        alu_cases.append(_case(
            "thk_alu_add", f"base.alu.add.{idx}", "pdp11.inst.alu",
            _enc("add r1, r0"), in0=a, in1=b, exp0=_pack_res_nzvc(res, n, z, v, c),
        ))

    sb.add_thunk("thk_alu_sub", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",             # src
        "\tmov\t8(r2), r0",             # dst: sub src, dst => dst - src!
        "\tsub\tr1, r0",
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    for idx, (src, dst) in enumerate([
        (0x0003, 0x0005),
        (0x0005, 0x0003),               # borrow -> C=1!
        (0x0001, 0x8000),               # -32768 - 1 -> V=1, C=0
        (0xffff, 0x7fff),               # 32767 - (-1) -> V=1, C=1
        (0x4321, 0x4321),               # Z=1, C=0
    ]):
        res = (dst - src) & MASK16
        n, z = _nz(res, 16)
        sd, ss, sr = (dst >> 15) & 1, (src >> 15) & 1, (res >> 15) & 1
        v = 1 if (sd != ss and sd != sr) else 0
        c = 1 if dst < src else 0       # PDP-11 SUB sets C on borrow!
        alu_cases.append(_case(
            "thk_alu_sub", f"base.alu.sub.{idx}", "pdp11.inst.alu",
            _enc("sub r1, r0"), in0=src, in1=dst, exp0=_pack_res_nzvc(res, n, z, v, c),
        ))

    # CMP src, dst (computes src - dst! Opposite of SUB!)
    sb.add_thunk("thk_alu_cmp", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",             # src
        "\tmov\t8(r2), r0",             # dst
        "\tcmp\tr1, r0",                # src - dst
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tclr\tr0",
        "\tjmp\t_pdp_ret_u32",
    ])
    for idx, (src, dst) in enumerate([
        (0x0005, 0x0003),               # 5 - 3 = +2, C=0
        (0x0003, 0x0005),               # 3 - 5 = -2, N=1, C=1
        (0x8000, 0x0001),               # -32768 - 1 -> V=1, C=0
    ]):
        res = (src - dst) & MASK16
        n, z = _nz(res, 16)
        ss, sd, sr = (src >> 15) & 1, (dst >> 15) & 1, (res >> 15) & 1
        v = 1 if (ss != sd and ss != sr) else 0
        c = 1 if src < dst else 0
        alu_cases.append(_case(
            "thk_alu_cmp", f"base.alu.cmp.{idx}", "pdp11.inst.alu",
            _enc("cmp r1, r0"), in0=src, in1=dst, exp0=_pack_res_nzvc(0, n, z, v, c),
        ))

    # Single-operand edge cases: INC (preserves C!), DEC (preserves C!), NEG (0x8000 & 0), COM, ADC, SBC
    for mnem, ins_txt, init_c, val, exp_v16, flags in [
        ("inc_ovf", "inc r0", 1, 0x7fff, 0x8000, (1, 0, 1, 1)),  # C=1 preserved!
        ("dec_ovf", "dec r0", 1, 0x8000, 0x7fff, (0, 0, 1, 1)),  # C=1 preserved!
        ("neg_min", "neg r0", 0, 0x8000, 0x8000, (1, 0, 1, 1)),  # V=1, C=1
        ("neg_z",   "neg r0", 1, 0x0000, 0x0000, (0, 1, 0, 0)),  # C=0 iff result==0!
        ("com_v",   "com r0", 0, 0xa5a5, 0x5a5a, (0, 0, 0, 1)),  # C always 1, V=0
        ("adc_ovf", "adc r0", 1, 0xffff, 0x0000, (0, 1, 0, 1)),  # 0xffff+1 -> 0, Z=1, C=1
        ("sbc_bor", "sbc r0", 1, 0x0000, 0xffff, (1, 0, 0, 1)),  # 0-1 -> 0xffff, N=1, C=1
        ("incb_ov", "incb r0", 1, 0x127f, 0x1280, (1, 0, 1, 1)), # hi byte 0x12 untouched!
    ]:
        tname = f"thk_alu_{mnem}"
        sb.add_thunk(tname, [
            "\tmov\t2(sp), r2",
            "\tmov\t0(r2), r0",
            "\tsec" if init_c else "\tclc",
            f"\t{ins_txt}",
            "\tjsr\tpc, _pdp_get_nzvc",
            "\tjmp\t_pdp_ret_u32",
        ])
        alu_cases.append(_case(
            tname, f"base.alu.{mnem}.0", "pdp11.inst.alu",
            _enc(ins_txt), in0=val, exp0=_pack_res_nzvc(exp_v16, *flags),
        ))
    sb.add_group("base.alu", CAP_PDP11_BASE, 0, 0, alu_cases)

    # =========================================================================
    # 3. base.logic_shift — BIT/BIC/BIS, ASL/ASR/ROL/ROR (V=N^C!), SWAB
    # =========================================================================
    ls_cases: list[dict] = []
    sb.add_thunk("thk_log_bit_bic_bis", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r0",             # 0xa55a
        "\tmov\t#0x0ff0, r1",
        "\tsec",
        "\tbit\tr1, r0",                # 0x0550 != 0 -> N=0 Z=0 V=0 C=1 (r0 unchanged!)
        "\tjsr\tpc, _pdp_get_nzvc",     # r3 = 1
        "\tbic\tr1, r0",                # 0xa00a
        "\tbis\t#0x03c0, r0",           # 0xa3ca
        "\tjmp\t_pdp_ret_u32",
    ])
    ls_cases.append(_case("thk_log_bit_bic_bis", "base.logic.bit_bic_bis.0", "pdp11.inst.logic_shift",
                          _enc("bic r1, r0"), in0=0xa55a, exp0=(1 << 16) | 0xa3ca))

    # Shifts & Rotates with exact V = N ^ C verification!
    for name, ins_txt, init_c, val, exp_v, n, z, c in [
        ("asl_vc",  "asl r0",  0, 0x4001, 0x8002, 1, 0, 0),  # V = 1^0 = 1
        ("asl_c1",  "asl r0",  0, 0xc000, 0x8000, 1, 0, 1),  # V = 1^1 = 0
        ("asr_neg", "asr r0",  0, 0x8001, 0xc000, 1, 0, 1),  # V = 1^1 = 0
        ("asr_pos", "asr r0",  0, 0x0001, 0x0000, 0, 1, 1),  # V = 0^1 = 1
        ("rol_c1",  "rol r0",  1, 0x4000, 0x8001, 1, 0, 0),  # V = 1^0 = 1
        ("ror_c1",  "ror r0",  1, 0x0002, 0x8001, 1, 0, 0),  # V = 1^0 = 1
        ("aslb_v",  "aslb r0", 0, 0xaa40, 0xaa80, 1, 0, 0),  # hi byte 0xaa preserved!
        ("rorb_c1", "rorb r0", 1, 0x5501, 0x5580, 1, 0, 1),  # hi byte 0x55 preserved!
    ]:
        tname = f"thk_sh_{name}"
        v = n ^ c
        sb.add_thunk(tname, [
            "\tmov\t2(sp), r2",
            "\tmov\t0(r2), r0",
            "\tsec" if init_c else "\tclc",
            f"\t{ins_txt}",
            "\tjsr\tpc, _pdp_get_nzvc",
            "\tjmp\t_pdp_ret_u32",
        ])
        ls_cases.append(_case(
            tname, f"base.shift.{name}.0", "pdp11.inst.logic_shift",
            _enc(ins_txt), in0=val, exp0=_pack_res_nzvc(exp_v, n, z, v, c),
        ))

    # SWAB: N/Z set from LOW BYTE of result; C=0; V=0 (or unchanged on 11/20!)
    sb.add_thunk("thk_swab", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r0",
        "\tsec", "\tsev",
        "\tswab\tr0",
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    ls_cases.append(_case(
        "thk_swab", "base.shift.swab_neg_lo.0", "pdp11.inst.logic_shift",
        _enc("swab r0"), in0=0x8001,
        exp0=_pack_res_nzvc(0x0180, 1, 0, 0, 0),
        quirk_mask=QUIRK_SWAB_KEEPS_V,
        quirk_exp0=_pack_res_nzvc(0x0180, 1, 0, 1, 0),
    ))
    ls_cases.append(_case(
        "thk_swab", "base.shift.swab_zero_lo.0", "pdp11.inst.logic_shift",
        _enc("swab r0"), in0=0x0081,
        exp0=_pack_res_nzvc(0x8100, 0, 1, 0, 0),  # low byte == 0 -> Z=1, N=0!
        quirk_mask=QUIRK_SWAB_KEEPS_V,
        quirk_exp0=_pack_res_nzvc(0x8100, 0, 1, 1, 0),
    ))
    sb.add_group("base.logic_shift", CAP_PDP11_BASE, 0, 0, ls_cases)

    # =========================================================================
    # 4. base.branches — All 14 conditional branches across selected NZVC states,
    #                    CC ops, JSR r3 / RTS r3
    # =========================================================================
    br_cases: list[dict] = []
    # For a given (N,Z,V,C) set via CCC + SEN/SEZ/SEV/SEC, build 14-bit mask of taken branches!
    sb.add_thunk("thk_br_matrix", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",             # desired NZVC (0..15)
        "\tclr\tr0",                    # bitmask of taken branches
        # Helper macro: establish flags in r1 before each branch test? Even better:
        # branches NEVER modify flags! So set NZVC ONCE, then test all 14 branches!
        "\tccc",
        "\tbit\t#8, r1", "\tbeq\t1f", "\tsen",
        "1:\tbit\t#4, r1", "\tbeq\t2f", "\tsez",
        "2:\tbit\t#2, r1", "\tbeq\t3f", "\tsev",
        "3:\tbit\t#1, r1", "\tbeq\t4f", "\tsec",
        "4:",
        # Wait: `bit` modifies N,Z,V! So set them via RTI with crafted PSW = r1!
        # WAIT: on standalone PDP-11, `mov r1, -(sp); mov #5f, -(sp); rti` sets exact NZVC = r1!
        "\tmov\tr1, -(sp)",
        "\tmov\t#5f, -(sp)",
        "\trti",
        "5:",
        # Now PSW<3:0> == r1, and `bis` modifies N,Z,V! So save r0? No, push/pop PSW or
        # better: compute branch results into stack words WITHOUT modifying flags?
        # Wait: `inc` modifies flags, `mov` modifies flags! So reload PSW from r1 before each!
        # Even simpler: a tiny subroutine `_br_set` that sets PSW = r1 via rti!
        "\tjsr\tpc, _b_set", "\tbne\t10f", "\tbr\t11f", "10:\tbis\t#0x0001, r0",
        "11:\tjsr\tpc, _b_set", "\tbeq\t12f", "\tbr\t13f", "12:\tbis\t#0x0002, r0",
        "13:\tjsr\tpc, _b_set", "\tbge\t14f", "\tbr\t15f", "14:\tbis\t#0x0004, r0",
        "15:\tjsr\tpc, _b_set", "\tblt\t16f", "\tbr\t17f", "16:\tbis\t#0x0008, r0",
        "17:\tjsr\tpc, _b_set", "\tbgt\t18f", "\tbr\t19f", "18:\tbis\t#0x0010, r0",
        "19:\tjsr\tpc, _b_set", "\tble\t20f", "\tbr\t21f", "20:\tbis\t#0x0020, r0",
        "21:\tjsr\tpc, _b_set", "\tbpl\t22f", "\tbr\t23f", "22:\tbis\t#0x0040, r0",
        "23:\tjsr\tpc, _b_set", "\tbmi\t24f", "\tbr\t25f", "24:\tbis\t#0x0080, r0",
        "25:\tjsr\tpc, _b_set", "\tbhi\t26f", "\tbr\t27f", "26:\tbis\t#0x0100, r0",
        "27:\tjsr\tpc, _b_set", "\tblos\t28f", "\tbr\t29f", "28:\tbis\t#0x0200, r0",
        "29:\tjsr\tpc, _b_set", "\tbvc\t30f", "\tbr\t31f", "30:\tbis\t#0x0400, r0",
        "31:\tjsr\tpc, _b_set", "\tbvs\t32f", "\tbr\t33f", "32:\tbis\t#0x0800, r0",
        "33:\tjsr\tpc, _b_set", "\tbcc\t34f", "\tbr\t35f", "34:\tbis\t#0x1000, r0",
        "35:\tjsr\tpc, _b_set", "\tbcs\t36f", "\tbr\t37f", "36:\tbis\t#0x2000, r0",
        "37:\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
        "_b_set:",
        "\tmov\t(sp)+, r3",            # return PC
        "\tmov\tr1, -(sp)",            # PSW = r1
        "\tmov\tr3, -(sp)",            # PC = return PC
        "\trti",
    ])
    for nzvc in (0x0, 0x2, 0x4, 0x5, 0x8, 0xa, 0xd, 0xf):
        n = (nzvc >> 3) & 1
        z = (nzvc >> 2) & 1
        v = (nzvc >> 1) & 1
        c = nzvc & 1
        mask = 0
        conds = [
            z == 0,                 # bne
            z == 1,                 # beq
            (n ^ v) == 0,           # bge
            (n ^ v) == 1,           # blt
            (z | (n ^ v)) == 0,     # bgt
            (z | (n ^ v)) == 1,     # ble
            n == 0,                 # bpl
            n == 1,                 # bmi
            (c | z) == 0,           # bhi
            (c | z) == 1,           # blos
            v == 0,                 # bvc
            v == 1,                 # bvs
            c == 0,                 # bcc
            c == 1,                 # bcs
        ]
        for bit, cond in enumerate(conds):
            if cond:
                mask |= 1 << bit
        br_cases.append(_case(
            "thk_br_matrix", f"base.branches.nzvc_{nzvc:x}", "pdp11.inst.branches",
            _enc("bge ."), in0=nzvc, exp0=mask,
        ))

    # JSR r3, sub + inline word arg + RTS r3 (classic PDP-11 linkage register)
    sb.add_thunk("thk_jsr_r3", [
        "\tmov\t2(sp), r2",
        "\tjsr\tr3, 1f",
        "\t.word\t0x4321",
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
        "1:\tmov\t(r3)+, r0",          # reads inline 0x4321, advances r3 past it!
        "\tadd\t#0x1111, r0",          # 0x5432
        "\trts\tr3",
    ])
    br_cases.append(_case("thk_jsr_r3", "base.branches.jsr_r3.0", "pdp11.inst.branches",
                          _enc("jsr r3, ."), exp0=0x5432))
    sb.add_group("base.branches", CAP_PDP11_BASE, 0, 0, br_cases)

    # =========================================================================
    # 5. ext.leis — XOR, SOB, SXT, RTT (differs from RTI on T-bit!)
    # =========================================================================
    leis_cases: list[dict] = []
    sb.add_thunk("thk_leis_xor_sob_sxt", [
        "\tmov\t2(sp), r2",
        "\tmov\t#0xa55a, r0",
        "\tmov\t#0x0ff0, r1",
        "\tsec",
        "\txor\tr1, r0",                # 0xaaaa (N=1, Z=0, V=0, C=1 preserved!)
        "\tsxt\tr3",                    # N=1 -> r3 = 0xffff (N=1, Z=0, V=0, C=1)
        "\tmov\t#5, r1",
        "\tclr\t-(sp)",
        "1:\tadd\tr1, (sp)",            # sum 5+4+3+2+1 = 15
        "\tsob\tr1, 1b",                # SOB does NOT alter flags!
        "\tadd\t(sp)+, r0",             # 0xaaaa + 15 = 0xaab9
        "\tjmp\t_pdp_ret_u32",
    ])
    leis_cases.append(_case("thk_leis_xor_sob_sxt", "ext.leis.xor_sob_sxt.0", "pdp11.inst.leis",
                            _enc("xor r1, r0"), exp0=(0xffff << 16) | 0xaab9))

    # SXT with N=0 clears destination and sets Z=1, preserves C=1
    sb.add_thunk("thk_leis_sxt_pos", [
        "\tmov\t2(sp), r2",
        "\tmov\t#0x1234, r0",
        "\tcln", "\tsec", "\tsev",
        "\tsxt\tr0",                    # r0 = 0x0000, N=0, Z=1, V=0, C=1
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    leis_cases.append(_case("thk_leis_sxt_pos", "ext.leis.sxt_n0.0", "pdp11.inst.leis",
                            _enc("sxt r0"), exp0=_pack_res_nzvc(0, 0, 1, 0, 1)))
    sb.add_group("ext.leis", CAP_PDP11_LEIS, 0, 0, leis_cases)

    # =========================================================================
    # 6. ext.mark — MARK instruction (present on 11/40..J-11 & VM1/2, absent T-11!)
    # =========================================================================
    sb.add_thunk("thk_ext_mark", [
        "\tmov\t2(sp), r2",
        "\tmov\tsp, r1",
        "\tmov\tr5, -(sp)",             # save r5 safely in memory (r4/r5 callee-saved!)
        "\tmov\t#2f, r5",
        "\tmark\t1",                    # SP <- 1f + 2 = 1f+2; PC <- 2f; R5 <- *(1f+2) = 0x5678
        "1:\t.word\t0x1111, 0x5678",
        "2:\tmov\tr5, r0",              # r0 MUST be 0x5678!
        "\tmov\tr1, sp",
        "\tmov\t-2(sp), r5",            # restore r5 (saved at r1-2)
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    sb.add_group("ext.mark", CAP_PDP11_MARK, 0, 0, [
        _case("thk_ext_mark", "ext.mark.mark1.0", "pdp11.inst.leis",
              _enc("mark 1"), exp0=0x5678),
    ])

    # =========================================================================
    # 7. ext.eis — MUL, DIV, ASH, ASHC (runs live on K1801VM2 uknc & EIS PDP-11!)
    # =========================================================================
    eis_cases: list[dict] = []

    # MUL src, r0 (even reg -> 32-bit signed product r0=hi, r1=lo; C=1 if outside s16!)
    sb.add_thunk("thk_eis_mul_even", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r0",             # multiplicand (in r0)
        "\tmov\t8(r2), r3",             # multiplier (src)
        "\tmul\tr3, r0",                # (r0:r1) = r0 * r3
        "\tjsr\tpc, _pdp_get_nzvc",     # capture N/Z/V/C BEFORE mov clobbers flags!
        "\tmov\tr0, 26(r2)",            # hi16
        "\tmov\tr1, 24(r2)",            # lo16
        "\tmov\tr3, 28(r2)",            # flags in word 2
        "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    for idx, (a, b) in enumerate([
        (100, 200),                     # +20000 (fits in s16 -> C=0)
        (1000, 1000),                   # +1000000 (0x000f4240 -> C=1!)
        (-300, 400),                    # -120000 (0xfffe2b40 -> N=1, C=1!)
        (0, 12345),                     # 0 (Z=1, C=0)
    ]):
        prod = sext(a & MASK16, 16) * sext(b & MASK16, 16)
        u32 = prod & MASK32
        n = 1 if prod < 0 else 0
        z = 1 if prod == 0 else 0
        c = 1 if (prod < -32768 or prod > 32767) else 0
        nzvc = (n << 3) | (z << 2) | c
        eis_cases.append(_case(
            "thk_eis_mul_even", f"ext.eis.mul_even.{idx}", "pdp11.inst.eis",
            _enc("mul r3, r0"), in0=a & MASK16, in1=b & MASK16,
            exp0=(nzvc << 32) | u32,
        ))

    # DIV src, r0: (r0:r1) / src -> r0 = quot, r1 = rem
    sb.add_thunk("thk_eis_div", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",             # lo16
        "\tmov\t2(r2), r0",             # hi16
        "\tmov\t8(r2), r3",             # divisor
        "\tdiv\tr3, r0",                # r0=quot, r1=rem
        "\tjsr\tpc, _pdp_get_nzvc",     # capture N/Z/V/C BEFORE mov clobbers flags!
        "\tbit\t#2, r3",                # EB-23657-18: N and Z are unspecified when V=1
        "\tbeq\t1f",
        "\tbic\t#0xc, r3",
        "1:\tmov\tr0, 24(r2)",          # lo16 = quot
        "\tmov\tr1, 26(r2)",            # hi16 = rem
        "\tmov\tr3, 28(r2)",
        "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    for idx, (num, den, q, rem, n, z, v, c) in enumerate([
        (100000, 300, 333, 100, 0, 0, 0, 0),
        (-100000, 300, -333 & MASK16, -100 & MASK16, 1, 0, 0, 0),
        (100000, 1, 0x0001, 0x86a0, 0, 0, 1, 0),  # overflow: V=1, regs unchanged (hi=1, lo=0x86a0)!
        (100, 0, 0x0000, 100, 0, 0, 1, 1),        # div by 0: V=1, C=1!
    ]):
        nzvc = (n << 3) | (z << 2) | (v << 1) | c
        eis_cases.append(_case(
            "thk_eis_div", f"ext.eis.div.{idx}", "pdp11.inst.eis",
            _enc("div r3, r0"), in0=num & MASK32, in1=den & MASK16,
            exp0=(nzvc << 32) | ((rem & MASK16) << 16) | (q & MASK16),
        ))

    # ASH src, r0 (6-bit signed shift count -32..+31)
    sb.add_thunk("thk_eis_ash", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r0",
        "\tmov\t8(r2), r1",
        "\tash\tr1, r0",
        "\tjsr\tpc, _pdp_get_nzvc",
        "\tjmp\t_pdp_ret_u32",
    ])
    for idx, (val, cnt, exp_v, n, z, v, c) in enumerate([
        (0x0001, 4,  0x0010, 0, 0, 0, 0),
        (0x2000, 2,  0x8000, 1, 0, 1, 0),  # sign changed during left shift -> V=1!
        (0x8008, -3, 0xf001, 1, 0, 0, 0),  # arithmetic right shift, last out=0
        (0x8004, -3, 0xf000, 1, 0, 0, 1),  # arithmetic right shift, last out=1 -> C=1!
    ]):
        eis_cases.append(_case(
            "thk_eis_ash", f"ext.eis.ash.{idx}", "pdp11.inst.eis",
            _enc("ash r1, r0"), in0=val, in1=cnt & MASK16,
            exp0=_pack_res_nzvc(exp_v, n, z, v, c),
        ))

    # ASHC src, r0 (32-bit combined shift on r0:r1)
    sb.add_thunk("thk_eis_ashc", [
        "\tmov\t2(sp), r2",
        "\tmov\t0(r2), r1",             # lo16
        "\tmov\t2(r2), r0",             # hi16
        "\tmov\t8(r2), r3",             # shift count
        "\tashc\tr3, r0",
        "\tjsr\tpc, _pdp_get_nzvc",     # capture N/Z/V/C BEFORE mov clobbers flags!
        "\tmov\tr1, 24(r2)",
        "\tmov\tr0, 26(r2)",
        "\tmov\tr3, 28(r2)",
        "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    for idx, (val32, cnt, exp32, n, z, v, c) in enumerate([
        (0x00018000, 4,  0x00180000, 0, 0, 0, 0),
        (0x80000010, -4, 0xf8000001, 1, 0, 0, 0),
    ]):
        nzvc = (n << 3) | (z << 2) | (v << 1) | c
        eis_cases.append(_case(
            "thk_eis_ashc", f"ext.eis.ashc.{idx}", "pdp11.inst.eis",
            _enc("ashc r3, r0"), in0=val32, in1=cnt & MASK16,
            exp0=(nzvc << 32) | exp32,
        ))
    sb.add_group("ext.eis", CAP_PDP11_EIS, 0, 0, eis_cases)

    # =========================================================================
    # 8. ext.mxps & ext.mfpt — MTPS/MFPS & MFPT
    # =========================================================================
    sb.add_thunk("thk_ext_mxps", [
        "\tmov\t2(sp), r2",
        "\tmtps\t#0o215",               # priority=4 (0200), try setting T=020 (NO: 0215 has T=0, NZVC=1101=015; try 0235 with T=1!)
        "\tmtps\t#0o235",               # T-bit (0o020) MUST NOT be modified by MTPS!
        "\tmfps\tr0",                   # bit 7=1 (0o200) -> MUST sign-extend to 0xff8d (0o177615)!
        "\tmtps\t#0",                   # restore PSW=0
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    sb.add_group("ext.mxps", CAP_PDP11_MXPS, 0, 0, [
        _case("thk_ext_mxps", "ext.mxps.mtps_mfps.0", "pdp11.inst.mxps_mfpt",
              _enc("mfps r0"), exp0=0xff8d),
    ])

    sb.add_thunk("thk_ext_mfpt", [
        "\tmov\t2(sp), r2",
        "\tscc",                        # N=Z=V=C=1 — MFPT MUST NOT alter flags!
        "\tmfpt",                       # r0<7:0> = 1 (11/44), 3 (F11), 4 (T11), 5 (J11)
        "\tjsr\tpc, _pdp_get_nzvc",     # r3 MUST still be 0xf!
        "\tbic\t#0xff00, r0",
        # Validate r0 in {1, 3, 4, 5}: return (flags<<16) | (1 if valid else r0)
        "\tcmp\t#1, r0", "\tbeq\t1f",
        "\tcmp\t#3, r0", "\tbeq\t1f",
        "\tcmp\t#4, r0", "\tbeq\t1f",
        "\tcmp\t#5, r0", "\tbeq\t1f",
        "\tbr\t2f",
        "1:\tmov\t#1, r0",
        "2:\tjmp\t_pdp_ret_u32",
    ])
    sb.add_group("ext.mfpt", CAP_PDP11_MFPT, 0, 0, [
        _case("thk_ext_mfpt", "ext.mfpt.id_flags.0", "pdp11.inst.mxps_mfpt",
              _enc("mfpt"), exp0=(0xf << 16) | 1),
    ])

    # =========================================================================
    # 9. ext.fis & ext.fp11 (gated on CAP_PDP11_FIS / CAP_PDP11_FP11 for real HW)
    # =========================================================================
    hi_15, lo_15 = _dec_f32_words(1.5)
    hi_225, lo_225 = _dec_f32_words(2.25)
    hi_375, lo_375 = _dec_f32_words(3.75)

    sb.add_thunk("thk_ext_fis", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",
        # FIS stack layout (r0 points to top of 4-word stack: (r0)=B_hi, 2(r0)=B_lo, 4(r0)=A_hi, 6(r0)=A_lo)
        f"\tmov\t#0x{hi_225:04x}, (r0)",
        f"\tmov\t#0x{lo_225:04x}, 2(r0)",
        f"\tmov\t#0x{hi_15:04x}, 4(r0)",
        f"\tmov\t#0x{lo_15:04x}, 6(r0)",
        "\tfadd\tr0",                   # pops B, replaces A with A+B (r0 += 4)
        "\tmov\t2(r0), 24(r2)",         # lo16
        "\tmov\t(r0), 26(r2)",          # hi16
        "\tclr\t28(r2)", "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    sb.add_group("ext.fis", CAP_PDP11_FIS, 0, 0, [
        _case("thk_ext_fis", "ext.fis.fadd.0", "pdp11.inst.fis",
              _enc("fadd r0"), exp0=(hi_375 << 16) | lo_375),
    ])

    sb.add_thunk("thk_ext_fp11", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",
        f"\tmov\t#0x{hi_15:04x}, (r0)",
        f"\tmov\t#0x{lo_15:04x}, 2(r0)",
        f"\tmov\t#0x{hi_225:04x}, 4(r0)",
        f"\tmov\t#0x{lo_225:04x}, 6(r0)",
        "\tsetf",
        "\tldf\t(r0), ac0",
        "\taddf\t4(r0), ac0",
        "\tstf\tac0, 8(r0)",
        "\tmov\t10(r0), 24(r2)",
        "\tmov\t8(r0), 26(r2)",
        "\tclr\t28(r2)", "\tclr\t30(r2)",
        "\trts\tpc",
    ])
    sb.add_group("ext.fp11", CAP_PDP11_FP11, 0, 0, [
        _case("thk_ext_fp11", "ext.fp11.addf.0", "pdp11.inst.fp11",
              _enc("addf 4(r0), ac0"), exp0=(hi_375 << 16) | lo_375),
    ])

    # =========================================================================
    # 10. behav.family_quirks — DEC Appendix B family differences
    # =========================================================================
    fq_cases: list[dict] = []
    sb.add_thunk("thk_fq_mov_inc", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",
        "\tmov\tr0, r1",                # save original r0
        "\tmov\tr0, (r0)+",
        "\tmov\t(r1), r0",
        "\tsub\tr1, r0",                # 0 (original) or 2 (incremented!)
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    fq_cases.append(_case(
        "thk_fq_mov_inc", "behav.family_quirks.mov_r_inc.0", "pdp11.behav.family_quirks",
        _enc("mov r0, (r0)+"), exp0=0,
        quirk_mask=QUIRK_MOV_RN_INC_NEW, quirk_exp0=2,
    ))

    sb.add_thunk("thk_fq_jmp_inc", [
        "\tmov\t2(sp), r2",
        "\tmov\t#1f, r0",
        "\tjmp\t(r0)+",
        "1:\tbr\t2f",                   # original R0 landed here -> 0
        "\tmov\t#1, r0",                # R0+2 landed here -> 1
        "\tbr\t3f",
        "2:\tclr\tr0",
        "3:\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    fq_cases.append(_case(
        "thk_fq_jmp_inc", "behav.family_quirks.jmp_inc.0", "pdp11.behav.family_quirks",
        _enc("jmp (r0)+"), exp0=0,
        quirk_mask=QUIRK_JMP_INC_NEW, quirk_exp0=1,
    ))
    sb.add_group("behav.family_quirks", CAP_PDP11_BASE, 0, 0, fq_cases)

    # =========================================================================
    # 11. behav.traps — EMT (030), TRAP (034), BPT (014), IOT (020),
    #                   Illegal (010), Odd-address (004), T-bit Trace (014)
    # =========================================================================
    tr_cases: list[dict] = []
    for name, ins_txt, kind, vec in [
        ("emt",  "emt 0o42",       OG_TRAP_OTHER,   0o030),
        ("trap", "trap 0o17",      OG_TRAP_OTHER,   0o034),
        ("bpt",  "bpt",            OG_TRAP_OTHER,   0o014),
        ("iot",  "iot",            OG_TRAP_OTHER,   0o020),
        ("ill",  ".word 0o000210", OG_TRAP_ILLEGAL, 0o010),
    ]:
        tname = f"thk_tr_{name}"
        sb.add_thunk(tname, [f"\t{ins_txt}", "\trts\tpc"])
        op = 0o000210 if name == "ill" else _enc(ins_txt)
        tr_cases.append(_case(
            tname, f"behav.traps.{name}.0", "pdp11.behav.traps",
            op, exp0=vec, exp_trap=kind,
        ))

    # PSW T-bit (0o020) single-step trace via RTI -> traps to vector 014 after NOP!
    sb.add_thunk("thk_tr_tbit", [
        "\tmov\t#0o020, -(sp)",         # PSW with T-bit set
        "\tmov\t#1f, -(sp)",
        "\trti",
        "1:\tnop",                      # after this instruction, T-bit traps to vec 014!
        "\tnop",
        "\trts\tpc",
    ])
    tr_cases.append(_case(
        "thk_tr_tbit", "behav.traps.tbit_rti.0", "pdp11.behav.traps",
        _enc("rti"), exp0=0o014, exp_trap=OG_TRAP_OTHER,
    ))
    sb.add_group("behav.traps", CAP_PDP11_TRAPS, 0, 0, tr_cases)

    # Appendix B Item 15: Odd-address word trap (11/20,34,40,44,45,60,70,J-11) vs ignore bit 0 (LSI-11, F-11, T-11)
    sb.add_thunk("thk_tr_odd_addr", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r0",
        "\tinc\tr0",                    # odd address!
        "\tmov\t(r0), r1",              # word access to odd addr -> vector 004!
        "\trts\tpc",
    ])
    sb.add_group("behav.odd_trap", CAP_PDP11_TRAPS | CAP_PDP11_ODD_TRAP, 0, 0, [
        _case("thk_tr_odd_addr", "behav.traps.odd_addr.0", "pdp11.behav.traps",
              _enc("mov (r0), r1"), exp0=0o004, exp_trap=OG_TRAP_UNALIGN),
    ])

    sb.add_thunk("thk_odd_ignore", [
        "\tmov\t2(sp), r2",
        "\tmov\t40(r2), r1",
        "\tmov\t#0xbeef, (r1)",
        "\tinc\tr1",                    # odd address on T-11 / LSI-11 / F-11 ignores bit 0!
        "\tmov\t(r1), r0",              # reads aligned word at scratch+0 = 0xbeef
        "\tclr\tr3",
        "\tjmp\t_pdp_ret_u32",
    ])
    sb.add_group("behav.odd_ignore", CAP_PDP11_BASE, CAP_PDP11_ODD_TRAP, 0, [
        _case("thk_odd_ignore", "behav.family_quirks.odd_ignore.0", "pdp11.behav.family_quirks",
              _enc("mov (r1), r0"), exp0=0xbeef),
    ])

    # =========================================================================
    # 12. Cross-generation illegal-instruction guards (must trap vector 010!)
    # =========================================================================
    g_eis: list[dict] = []
    for name, ins_txt in [
        ("mul",  "mul #2, r0"),
        ("div",  "div #2, r0"),
        ("ash",  "ash #1, r0"),
        ("ashc", "ashc #1, r0"),
    ]:
        tname = f"thk_gd_no_eis_{name}"
        sb.add_thunk(tname, ["\tclr\tr0", "\tclr\tr1", f"\t{ins_txt}", "\trts\tpc"])
        g_eis.append(_case(
            tname, f"guard.no_eis.{name}", "pdp11.behav.gen_guard",
            _enc(ins_txt), exp0=0o010, exp_trap=OG_TRAP_ILLEGAL,
        ))
    sb.add_group("guard.no_eis", CAP_PDP11_TRAPS, CAP_PDP11_EIS, 0, g_eis)

    sb.add_thunk("thk_gd_no_mark", ["\tmark\t0", "\trts\tpc"])
    sb.add_group("guard.no_mark", CAP_PDP11_TRAPS, CAP_PDP11_MARK, 0, [
        _case("thk_gd_no_mark", "guard.no_mark.0", "pdp11.behav.gen_guard",
              _enc("mark 0"), exp0=0o010, exp_trap=OG_TRAP_ILLEGAL),
    ])

    sb.add_thunk("thk_gd_no_mfpt", ["\tmfpt", "\trts\tpc"])
    sb.add_group("guard.no_mfpt", CAP_PDP11_TRAPS, CAP_PDP11_MFPT, 0, [
        _case("thk_gd_no_mfpt", "guard.no_mfpt.0", "pdp11.behav.gen_guard",
              _enc("mfpt"), exp0=0o010, exp_trap=OG_TRAP_ILLEGAL),
    ])

    cov = load_coverage("pdp11")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "pdp11",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
