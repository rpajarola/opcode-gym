"""
SPARC (V7, V8, and V8+/V9) test suite generator for opcode-gym (MIT License).

Covers:
  1. int.alu         (ADD/SUB/ADDcc/SUBcc/ADDX/SUBX/ADDXcc/SUBXcc + exact ICC N/Z/V/C, SETHI, %g0)
  2. int.logic       (AND/ANDN/OR/ORN/XOR/XNOR + cc variants)
  3. int.shift       (SLL/SRL/SRA reg & imm, count mod 32)
  4. int.mulscc_tag  (MULScc 32-step Y multiply, TADDcc/TSUBcc tag & signed overflow)
  5. mem.ldst        (LDSB/LDUB/LDSH/LDUH/LD/LDD/STB/STH/ST/STD big-endian, LDSTUB)
  6. ctl.flow        (All 16 Bicc, delay-slot annul ,a taken/untaken, CALL/JMPL, 16-deep SAVE/RESTORE)
  7. fp.v7           (Single & Double IEEE 754 ALU/CVT, FCMP/FBfcc all 16 + NaN, 4 FSR.RD modes, FSR.aexc)
  8. cpu.v8          (UMUL/SMUL/UMULcc/SMULcc, UDIV/SDIV/UDIVcc/SDIVcc + 32-bit saturation, SWAP, STBAR)
  9. cpu.v8_fsqrt    (FSQRTs, FSQRTd)
 10. cpu.v8_fsmuld   (FSMULD single*single -> exact double, skipped on MicroSPARC I)
 11. cpu.v9          (V8+ 64-bit MULX/UDIVX/SDIVX, SLLX/SRLX/SRAX, LDX/STX/LDSW, CAS, POPC, MOVcc/MOVr, BPcc/BPr, FMOVcc/FMOVr, F*TOx/FxTO*)
 12. trap.user       (Illegal instruction, unaligned LD, TADDccTV tag overflow)
 13. trap.v8         (UDIV/SDIV divide by zero)
 14. cpu.sup         (Bare-metal Supervisor: PSR/WIM/TBR, ASI LDA/STA, real WIM window overflow/underflow, TA 8, FP_DISABLED EF=0)
"""

from __future__ import annotations

import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import MASK32, MASK64, f32_bits, f64_bits
from tools.asm.sparc import SparcAssembler
from tools.coverage import compute_counts, load_coverage

# Capability bits (must match rt/sparc/rt_*.S)
CAP_SPARC_V7 = 1 << 0
CAP_SPARC_FPU = 1 << 1
CAP_SPARC_V8_MULDIV = 1 << 2
CAP_SPARC_V8_FSMULD = 1 << 3
CAP_SPARC_V8_FSQRT = 1 << 4
CAP_SPARC_V9 = 1 << 5
CAP_SPARC_TRAPS = 1 << 6
CAP_SPARC_SUP = 1 << 7
CAP_SPARC_SPARCLITE = 1 << 8
CAP_SPARC_LEON3 = 1 << 9
CAP_SPARC_VIS1 = 1 << 10
CAP_SPARC_VIS2 = 1 << 11
CAP_SPARC_FPU_QUAD = 1 << 12

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_UNALIGN = 3
OG_TRAP_FEN = 4
OG_TRAP_MEM = 5
OG_TRAP_PRIV = 6
OG_TRAP_OTHER = 7

# ICC bit masks in our 4-bit helper return (N=8, Z=4, V=2, C=1)
ICC_N = 8
ICC_Z = 4
ICC_V = 2
ICC_C = 1


def _icc_add(a: int, b: int, cin: int = 0) -> tuple[int, int]:
    ua, ub = a & MASK32, b & MASK32
    s = ua + ub + (cin & 1)
    r = s & MASK32
    fl = 0
    if r & 0x80000000:
        fl |= ICC_N
    if r == 0:
        fl |= ICC_Z
    if ((~(ua ^ ub)) & (r ^ ua)) & 0x80000000:
        fl |= ICC_V
    if s > MASK32:
        fl |= ICC_C
    return r, fl


def _icc_sub(a: int, b: int, cin: int = 0) -> tuple[int, int]:
    ua, ub = a & MASK32, b & MASK32
    d = ua - ub - (cin & 1)
    r = d & MASK32
    fl = 0
    if r & 0x80000000:
        fl |= ICC_N
    if r == 0:
        fl |= ICC_Z
    if ((ua ^ ub) & (r ^ ua)) & 0x80000000:
        fl |= ICC_V
    if d < 0:
        fl |= ICC_C  # SPARC sets C=1 on borrow!
    return r, fl


def _icc_nz(v: int) -> int:
    u = v & MASK32
    return (ICC_N if (u & 0x80000000) else 0) | (ICC_Z if u == 0 else 0)


def _enc(insn: str) -> int:
    a = SparcAssembler()
    a.add_source(".text\n\t" + insn + "\n")
    return struct.unpack(">I", a.assemble().data[:4])[0]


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


# Leaf helper: reads current ICC (N=8, Z=4, V=2, C=1) into %g4 without touching %psr!
_READ_ICC_G4 = [
    "\tmov\t0, %g4",
    "\tbneg\t1f; nop; ba 2f; nop",
    "1:\tor\t%g4, 8, %g4",
    "2:\tbe\t3f; nop; ba 4f; nop",
    "3:\tor\t%g4, 4, %g4",
    "4:\tbvs\t5f; nop; ba 6f; nop",
    "5:\tor\t%g4, 2, %g4",
    "6:\tbcs\t7f; nop; ba 8f; nop",
    "7:\tor\t%g4, 1, %g4",
    "8:",
]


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
            "/* Generated by arch/sparc/gen_suite.py (MIT License). */",
            "",
            ".text",
            ".align 2",
            "/* Helper: _read_icc() -> %g4 = N(8)|Z(4)|V(2)|C(1) without touching %psr or %o0..%o5 */",
            "_sparc_read_icc:",
        ] + _READ_ICC_G4 + ["\tretl", "\tnop", ""]

        for name, body in self.thunks.items():
            lines.append(".align 2")
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 2")
        arch_lbl = self.intern("sparc")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        # struct og_case (size=80, ptr_size=4): 8 quads + .word fn, id, spec, 0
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
                    f"\t.word {c['fn']}, {self.strings[c['id']]}, {self.strings[c['spec']]}, 0"
                )
            lines.append("")

        # struct og_group (size=40, ptr_size=4): 4 quads + .word name, cases
        lines.append(".align 3")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.word {self.strings[g['name']]}, og_cases_{gi}")
        lines.append("")

        # struct og_suite (size=48, ptr_size=4): 5 quads + .word arch_name, groups
        lines.append(".align 3")
        lines.append(".globl og_sparc_suite")
        lines.append("og_sparc_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.word {arch_lbl}, og_groups")
        lines.append("")
        return "\n".join(lines) + "\n"


def _store_u64(hi: str = "%g4", lo: str = "%g3") -> list[str]:
    return [f"\tst\t{hi}, [%o0 + 24]", f"\tst\t{lo}, [%o0 + 28]"]


def _store_u32(lo: str = "%g3") -> list[str]:
    return ["\tst\t%g0, [%o0 + 24]", f"\tst\t{lo}, [%o0 + 28]"]


def build_sparc_suite() -> tuple[str, dict]:
    sb = SuiteBuilder()

    # =========================================================================
    # 1. int.alu — ADD/SUB/ADDcc/SUBcc/ADDX/SUBX/ADDXcc/SUBXcc, SETHI, %g0
    # =========================================================================
    alu_cases: list[dict] = []

    for name, mnem, has_cin in [
        ("addcc", "addcc", False), ("subcc", "subcc", False),
        ("addxcc", "addxcc", True), ("subxcc", "subxcc", True),
    ]:
        body = [
            "\tld\t[%o0 + 4], %g1",
            "\tld\t[%o0 + 12], %g2",
        ]
        if has_cin:
            body += [
                "\tld\t[%o0 + 20], %g3",    # cin (0 or 1)
                "\tset\t0xffffffff, %g5",
                "\taddcc\t%g5, %g3, %g0",    # sets C = cin!
            ]
        body += [
            f"\t{mnem}\t%g1, %g2, %g3",
            "\tmov\t%o7, %g5",
            "\tcall\t_sparc_read_icc",
            "\tnop",
            "\tmov\t%g5, %o7",
        ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"]
        sb.add_thunk(f"thk_{name}", body)

    for tag, a, b in [
        ("basic", 100, 234),
        ("zero_c", 0xffffffff, 1),
        ("ovf_pos", 0x7fffffff, 1),
        ("ovf_neg", 0x80000000, 0x80000000),
    ]:
        r, fl = _icc_add(a, b)
        alu_cases.append(_case("thk_addcc", f"int.alu.add_sub.addcc_{tag}", "sparc.inst.alu",
                               _enc("addcc %g1, %g2, %g3"), in0=a, in1=b, exp0=(fl << 32) | r))

    for tag, a, b in [
        ("basic", 500, 123),
        ("eq", 0x12345678, 0x12345678),
        ("borrow", 0, 1),
        ("ovf", 0x80000000, 1),
    ]:
        r, fl = _icc_sub(a, b)
        alu_cases.append(_case("thk_subcc", f"int.alu.add_sub.subcc_{tag}", "sparc.inst.alu",
                               _enc("subcc %g1, %g2, %g3"), in0=a, in1=b, exp0=(fl << 32) | r))

    r, fl = _icc_add(0xffffffff, 0, 1)
    alu_cases.append(_case("thk_addxcc", "int.alu.carry_ext.addxcc_c1", "sparc.inst.alu",
                           _enc("addxcc %g1, %g2, %g3"), in0=0xffffffff, in1=0, in2=1, exp0=(fl << 32) | r))
    r, fl = _icc_add(0x7fffffff, 0, 1)
    alu_cases.append(_case("thk_addxcc", "int.alu.carry_ext.addxcc_ovf", "sparc.inst.alu",
                           _enc("addxcc %g1, %g2, %g3"), in0=0x7fffffff, in1=0, in2=1, exp0=(fl << 32) | r))
    r, fl = _icc_sub(0, 0, 1)
    alu_cases.append(_case("thk_subxcc", "int.alu.carry_ext.subxcc_b1", "sparc.inst.alu",
                           _enc("subxcc %g1, %g2, %g3"), in0=0, in1=0, in2=1, exp0=(fl << 32) | r))

    # SETHI & %g0 hardwired zero
    sb.add_thunk("thk_sethi_g0", [
        "\tsethi\t0x123456, %g1",       # 0x123456 << 10 = 0x48d15800
        "\tor\t%g1, 0x2ab, %g3",        # 0x48d15aab
        "\tadd\t%g3, 99, %g0",          # write to %g0 must be discarded!
        "\tsethi\t0x3fffff, %g0",       # write to %g0 via sethi must be discarded!
        "\tadd\t%g3, %g0, %g3",
        "\tmov\t%g0, %g4",
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    alu_cases.append(_case("thk_sethi_g0", "int.alu.sethi_g0.0", "sparc.inst.alu",
                           _enc("sethi 0x123456, %g1"), exp0=0x48d15aab))

    sb.add_group("int.alu", CAP_SPARC_V7, 0, 0, alu_cases)

    # =========================================================================
    # 2. int.logic — AND/ANDN/OR/ORN/XOR/XNOR + cc variants (must clear V=0, C=0!)
    # =========================================================================
    log_cases: list[dict] = []
    for mnem, pyop in [
        ("andcc", lambda a, b: a & b),
        ("andncc", lambda a, b: a & (~b & MASK32)),
        ("orcc", lambda a, b: a | b),
        ("orncc", lambda a, b: a | (~b & MASK32)),
        ("xorcc", lambda a, b: a ^ b),
        ("xnorcc", lambda a, b: ~(a ^ b) & MASK32),
    ]:
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 4], %g1",
            "\tld\t[%o0 + 12], %g2",
            "\t/* Pre-set V=1 and C=1 via 0x80000000 + 0x80000000 -> logic cc must clear both! */",
            "\tsethi\t0x200000, %g5",
            "\taddcc\t%g5, %g5, %g0",
            f"\t{mnem}\t%g1, %g2, %g3",
            "\tmov\t%o7, %g5",
            "\tcall\t_sparc_read_icc",
            "\tnop",
            "\tmov\t%g5, %o7",
        ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
        a, b = 0xa5f00f5a, 0x0f0ff0f0
        r = pyop(a, b)
        fl = _icc_nz(r)
        log_cases.append(_case(f"thk_{mnem}", f"int.logic.basic.{mnem}", "sparc.inst.logic",
                               _enc(f"{mnem} %g1, %g2, %g3"), in0=a, in1=b, exp0=(fl << 32) | r))

    # Zero flag check via xorcc x, x
    log_cases.append(_case("thk_xorcc", "int.logic.cc_flags.zero", "sparc.inst.logic",
                           _enc("xorcc %g1, %g2, %g3"), in0=0xdeadbeef, in1=0xdeadbeef,
                           exp0=(ICC_Z << 32) | 0))
    sb.add_group("int.logic", CAP_SPARC_V7, 0, 0, log_cases)

    # =========================================================================
    # 3. int.shift — SLL, SRL, SRA (reg & imm, mod-32 masking, sign extend)
    # =========================================================================
    sh_cases: list[dict] = []
    for mnem in ("sll", "srl", "sra"):
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 4], %g1",
            "\tld\t[%o0 + 12], %g2",
            f"\t{mnem}\t%g1, %g2, %g3",
        ] + _store_u32("%g3") + ["\tretl", "\tnop"])

    sh_cases.append(_case("thk_sll", "int.shift.basic.sll_4", "sparc.inst.shift",
                          _enc("sll %g1, %g2, %g3"), in0=0x12345678, in1=4, exp0=0x23456780))
    sh_cases.append(_case("thk_sll", "int.shift.basic.sll_mod32", "sparc.inst.shift",
                          _enc("sll %g1, %g2, %g3"), in0=0x12345678, in1=36, exp0=0x23456780))
    sh_cases.append(_case("thk_srl", "int.shift.basic.srl_4", "sparc.inst.shift",
                          _enc("srl %g1, %g2, %g3"), in0=0x87654321, in1=4, exp0=0x08765432))
    sh_cases.append(_case("thk_sra", "int.shift.basic.sra_neg", "sparc.inst.shift",
                          _enc("sra %g1, %g2, %g3"), in0=0x80000010, in1=4, exp0=0xf8000001))
    sh_cases.append(_case("thk_sra", "int.shift.basic.sra_31", "sparc.inst.shift",
                          _enc("sra %g1, %g2, %g3"), in0=0x80000000, in1=31, exp0=0xffffffff))
    sh_cases.append(_case("thk_sra", "int.shift.basic.sra_0", "sparc.inst.shift",
                          _enc("sra %g1, %g2, %g3"), in0=0x87654321, in1=32, exp0=0x87654321))
    sb.add_group("int.shift", CAP_SPARC_V7, 0, 0, sh_cases)

    # =========================================================================
    # 4. int.mulscc_tag — MULScc 32-step multiply & TADDcc / TSUBcc
    # =========================================================================
    mt_cases: list[dict] = []

    # Full 32-step unsigned multiply via MULScc + Y register (pure SPARC V7!)
    sb.add_thunk("thk_mulscc32", [
        "\tld\t[%o0 + 4], %g1",        # multiplicand -> %y
        "\tld\t[%o0 + 12], %g2",       # multiplier
        "\twr\t%g1, 0, %y",
        "\tnop; nop; nop",              # V7/V8 WRY 3-cycle delay!
        "\tandcc\t%g0, %g0, %g3",       # partial product = 0, N=0, V=0
        "\tmov\t32, %g4",
        "1:\tmulscc\t%g3, %g2, %g3",
        "\tsub\t%g4, 1, %g4",           # NOTE: sub (NOT subcc) so ICC from mulscc is preserved!
        "\t/* Use non-ICC-modifying loop? No: unroll 4x or check via saved ICC! */",
        "\t/* Wait: cmp modifies ICC! Must unroll 32x mulscc directly! */",
    ])
    # Replace with clean 32x unrolled MULScc (zero branches between steps so ICC N^V is untouched!)
    mulscc_body = [
        "\tld\t[%o0 + 4], %g1",        # multiplicand -> %y
        "\tld\t[%o0 + 12], %g2",       # multiplier (signed 32-bit or unsigned < 2^31)
        "\twr\t%g1, 0, %y",
        "\tnop; nop; nop",
        "\tandcc\t%g0, %g0, %g3",       # g3 = 0, N=0, V=0
    ] + ["\tmulscc\t%g3, %g2, %g3"] * 32 + [
        "\tmulscc\t%g3, %g0, %g3",      # final shift of last bit into %y!
        "\trd\t%y, %g4",
        "\tst\t%g3, [%o0 + 24]",        # hi 32 bits
        "\tst\t%g4, [%o0 + 28]",        # lo 32 bits
        "\tretl", "\tnop",
    ]
    sb.thunks["thk_mulscc32"] = mulscc_body

    mt_cases.append(_case("thk_mulscc32", "int.mulscc_tag.mulscc.pos", "sparc.inst.mulscc_tag",
                          _enc("mulscc %g3, %g2, %g3"), in0=0x12345, in1=0x6789,
                          exp0=0x12345 * 0x6789))
    mt_cases.append(_case("thk_mulscc32", "int.mulscc_tag.mulscc.big", "sparc.inst.mulscc_tag",
                          _enc("mulscc %g3, %g2, %g3"), in0=0x70000003, in1=0x00000015,
                          exp0=0x70000003 * 0x15))

    # TADDcc / TSUBcc (V=1 if low 2 bits of either operand != 0 OR 32-bit signed overflow)
    for mnem in ("taddcc", "tsubcc"):
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 4], %g1",
            "\tld\t[%o0 + 12], %g2",
            f"\t{mnem}\t%g1, %g2, %g3",
            "\tmov\t%o7, %g5",
            "\tcall\t_sparc_read_icc",
            "\tnop",
            "\tmov\t%g5, %o7",
        ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])

    r, fl = _icc_add(0x00000100, 0x00000200)
    mt_cases.append(_case("thk_taddcc", "int.mulscc_tag.tagged.tadd_ok", "sparc.inst.mulscc_tag",
                          _enc("taddcc %g1, %g2, %g3"), in0=0x100, in1=0x200, exp0=(fl << 32) | r))
    r, fl = _icc_add(0x00000101, 0x00000200)
    mt_cases.append(_case("thk_taddcc", "int.mulscc_tag.tagged.tadd_tagv", "sparc.inst.mulscc_tag",
                          _enc("taddcc %g1, %g2, %g3"), in0=0x101, in1=0x200, exp0=((fl | ICC_V) << 32) | r))
    r, fl = _icc_sub(0x00000300, 0x00000102)
    mt_cases.append(_case("thk_tsubcc", "int.mulscc_tag.tagged.tsub_tagv", "sparc.inst.mulscc_tag",
                          _enc("tsubcc %g1, %g2, %g3"), in0=0x300, in1=0x102, exp0=((fl | ICC_V) << 32) | r))
    r, fl = _icc_add(0x7ffffffc, 4)
    mt_cases.append(_case("thk_taddcc", "int.mulscc_tag.tagged.tadd_ovf", "sparc.inst.mulscc_tag",
                          _enc("taddcc %g1, %g2, %g3"), in0=0x7ffffffc, in1=4, exp0=(fl << 32) | r))
    sb.add_group("int.mulscc_tag", CAP_SPARC_V7, 0, 0, mt_cases)

    # =========================================================================
    # 5. mem.ldst — Big-Endian LDSB/LDUB/LDSH/LDUH/LD/LDD/STB/STH/ST/STD, LDSTUB
    # =========================================================================
    mem_cases: list[dict] = []

    sb.add_thunk("thk_mem_endian", [
        "\tld\t[%o0 + 44], %g1",       # scratch
        "\tset\t0x812345ff, %g2",
        "\tst\t%g2, [%g1]",
        "\tldsb\t[%g1 + 0], %g3",       # 0xffffff81
        "\tldub\t[%g1 + 0], %g4",       # 0x00000081
        "\tadd\t%g3, %g4, %g3",         # 0x00000002
        "\tldsh\t[%g1 + 0], %g4",       # 0xffff8123
        "\tlduh\t[%g1 + 2], %g5",       # 0x000045ff
        "\txor\t%g4, %g5, %g4",         # 0xffffc4dc
        "\t/* Verify STB/STH big-endian byte placement */",
        "\tst\t%g0, [%g1 + 8]",
        "\tmov\t0xaa, %g2", "\tstb\t%g2, [%g1 + 8]",
        "\tset\t0xbbcc, %g2", "\tsth\t%g2, [%g1 + 10]",
        "\tld\t[%g1 + 8], %g2",         # 0xaa00bbcc
        "\tadd\t%g2, %g3, %g3",         # 0xaa00bbce
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    mem_cases.append(_case("thk_mem_endian", "mem.ldst.endian_sign.0", "sparc.inst.mem",
                           _enc("ldsb [%g1], %g3"), exp0=(0xffffc4dc << 32) | 0xaa00bbce))

    sb.add_thunk("thk_mem_ldd_std", [
        "\tld\t[%o0 + 44], %g1",
        "\tset\t0x11223344, %o2",
        "\tset\t0x55667788, %o3",
        "\tstd\t%o2, [%g1 + 16]",
        "\tldd\t[%g1 + 16], %o4",
        "\tst\t%o4, [%o0 + 24]",
        "\tst\t%o5, [%o0 + 28]",
        "\tretl", "\tnop",
    ])
    mem_cases.append(_case("thk_mem_ldd_std", "mem.ldst.ldd_std.0", "sparc.inst.mem",
                           _enc("ldd [%g1], %o4"), exp0=0x1122334455667788))

    sb.add_thunk("thk_mem_ldstub", [
        "\tld\t[%o0 + 44], %g1",
        "\tmov\t0x42, %g2",
        "\tstb\t%g2, [%g1 + 24]",
        "\tldstub\t[%g1 + 24], %g3",    # g3 = 0x42, mem = 0xff
        "\tldub\t[%g1 + 24], %g4",      # g4 = 0xff
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    mem_cases.append(_case("thk_mem_ldstub", "mem.ldst.ldstub.0", "sparc.inst.mem",
                           _enc("ldstub [%g1], %g3"), exp0=(0xff << 32) | 0x42))
    sb.add_group("mem.ldst", CAP_SPARC_V7, 0, 0, mem_cases)

    # =========================================================================
    # 6. ctl.flow — All 16 Bicc, annul bit (,a), CALL/JMPL, 16-deep SAVE/RESTORE
    # =========================================================================
    ctl_cases: list[dict] = []

    bicc_list = ["bn", "be", "ble", "bl", "bleu", "bcs", "bneg", "bvs",
                 "ba", "bne", "bg", "bge", "bgu", "bcc", "bpos", "bvc"]
    # Test all 16 Bicc on (a - b) via subcc
    bicc_body = [
        "\tld\t[%o0 + 4], %g1",
        "\tld\t[%o0 + 12], %g2",
        "\tmov\t0, %g3",
    ]
    for i, cc in enumerate(bicc_list):
        bit = 1 << i
        set_bit = f"or\t%g3, 0x{bit:x}, %g3" if bit <= 0xfff else f"set\t0x{bit:x}, %g5; or %g3, %g5, %g3"
        bicc_body += [
            "\tsubcc\t%g1, %g2, %g0",
            f"\t{cc}\t1f",
            "\tnop",
            "\tba\t2f",
            "\tnop",
            f"1:\t{set_bit}",
            "2:",
        ]
    bicc_body += _store_u32("%g3") + ["\tretl", "\tnop"]
    sb.add_thunk("thk_bicc_all", bicc_body)

    def _bicc_mask(a: int, b: int) -> int:
        _, fl = _icc_sub(a, b)
        n = bool(fl & ICC_N); z = bool(fl & ICC_Z); v = bool(fl & ICC_V); c = bool(fl & ICC_C)
        conds = [
            False, z, z or (n ^ v), n ^ v, c or z, c, n, v,
            True, not z, not (z or (n ^ v)), not (n ^ v), not (c or z), not c, not n, not v,
        ]
        return sum((1 << i) for i, ok in enumerate(conds) if ok)

    for tag, a, b in [("eq", 5, 5), ("lt_u", 1, 2), ("gt_u", 10, 3), ("ovf", 0x80000000, 1)]:
        ctl_cases.append(_case("thk_bicc_all", f"ctl.flow.bicc_all.{tag}", "sparc.inst.control",
                               _enc("be ."), in0=a, in1=b, exp0=_bicc_mask(a, b)))

    # Branch annul bit (,a):
    # - Conditional taken (be,a): delay slot EXECUTES (+1)
    # - Conditional NOT taken (bne,a): delay slot is ANNULLED (must NOT add +2!)
    # - Unconditional BA,a: delay slot is ANNULLED (must NOT add +4!)
    # - Unconditional BN,a: delay slot is ANNULLED (must NOT add +8!)
    sb.add_thunk("thk_annul", [
        "\tmov\t0, %g3",
        "\tcmp\t%g0, %g0",
        "\tbe,a\t1f",
        "\tor\t%g3, 1, %g3",            # MUST execute (taken conditional)!
        "1:\tcmp\t%g0, %g0",
        "\tbne,a\t2f",
        "\tor\t%g3, 2, %g3",            # MUST be annulled (untaken conditional)!
        "2:\tba,a\t3f",
        "\tor\t%g3, 4, %g3",            # MUST be annulled (BA,a)!
        "3:\tbn,a\t4f",
        "\tor\t%g3, 8, %g3",            # MUST be annulled (BN,a)!
        "4:",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    ctl_cases.append(_case("thk_annul", "ctl.flow.annul.0", "sparc.behav.delay_annul",
                           _enc("be,a ."), exp0=1))

    # Deep 16-level recursive SAVE/RESTORE (exceeds NWINS=7/8 -> tests window spill/fill!)
    sb.add_thunk("thk_rec_sum", [
        "\tsave\t%sp, -96, %sp",
        "\tcmp\t%i0, 0",
        "\tbe\t1f",
        "\tmov\t0, %i1",
        "\tsub\t%i0, 1, %o0",
        "\tcall\tthk_rec_sum",
        "\tnop",
        "\tadd\t%o0, %i0, %i0",
        "\tret",
        "\trestore",
        "1:\tmov\t0, %i0",
        "\tret",
        "\trestore",
    ])
    sb.add_thunk("thk_call_win", [
        "\tsave\t%sp, -96, %sp",
        "\tmov\t16, %o0",
        "\tcall\tthk_rec_sum",          # sum(1..16) = 136
        "\tnop",
        "\tst\t%g0, [%i0 + 24]",
        "\tst\t%o0, [%i0 + 28]",
        "\tret",
        "\trestore",
    ])
    ctl_cases.append(_case("thk_call_win", "ctl.flow.call_win.rec16", "sparc.behav.windows",
                           _enc("save %sp, -96, %sp"), exp0=136))
    sb.add_group("ctl.flow", CAP_SPARC_V7, 0, 0, ctl_cases)

    # =========================================================================
    # 7. fp.v7 — SPARC V7/V8 IEEE 754 FPU (Single/Double ALU, CVT, FCMP/FBfcc, FSR)
    # =========================================================================
    fp_cases: list[dict] = []

    for mnem, sz in [("fadds", 4), ("fsubs", 4), ("fmuls", 4), ("fdivs", 4)]:
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 4], %f0",
            "\tld\t[%o0 + 12], %f1",
            f"\t{mnem}\t%f0, %f1, %f2",
            "\tst\t%g0, [%o0 + 24]",
            "\tst\t%f2, [%o0 + 28]",
            "\tretl", "\tnop",
        ])
    fp_cases.append(_case("thk_fadds", "fp.v7.arith_s.fadds", "sparc.inst.fpu_arith",
                          _enc("fadds %f0, %f1, %f2"), in0=f32_bits(1.5), in1=f32_bits(2.25), exp0=f32_bits(3.75)))
    fp_cases.append(_case("thk_fsubs", "fp.v7.arith_s.fsubs", "sparc.inst.fpu_arith",
                          _enc("fsubs %f0, %f1, %f2"), in0=f32_bits(10.0), in1=f32_bits(3.25), exp0=f32_bits(6.75)))
    fp_cases.append(_case("thk_fmuls", "fp.v7.arith_s.fmuls", "sparc.inst.fpu_arith",
                          _enc("fmuls %f0, %f1, %f2"), in0=f32_bits(-3.5), in1=f32_bits(4.0), exp0=f32_bits(-14.0)))
    fp_cases.append(_case("thk_fdivs", "fp.v7.arith_s.fdivs", "sparc.inst.fpu_arith",
                          _enc("fdivs %f0, %f1, %f2"), in0=f32_bits(22.0), in1=f32_bits(8.0), exp0=f32_bits(2.75)))

    for mnem in ("faddd", "fsubd", "fmuld", "fdivd"):
        sb.add_thunk(f"thk_{mnem}", [
            "\tldd\t[%o0 + 0], %f0",
            "\tldd\t[%o0 + 8], %f2",
            f"\t{mnem}\t%f0, %f2, %f4",
            "\tstd\t%f4, [%o0 + 24]",
            "\tretl", "\tnop",
        ])
    fp_cases.append(_case("thk_faddd", "fp.v7.arith_d.faddd", "sparc.inst.fpu_arith",
                          _enc("faddd %f0, %f2, %f4"), in0=f64_bits(1.5), in1=f64_bits(2.25), exp0=f64_bits(3.75)))
    fp_cases.append(_case("thk_fsubd", "fp.v7.arith_d.fsubd", "sparc.inst.fpu_arith",
                          _enc("fsubd %f0, %f2, %f4"), in0=f64_bits(10.0), in1=f64_bits(3.25), exp0=f64_bits(6.75)))
    fp_cases.append(_case("thk_fmuld", "fp.v7.arith_d.fmuld", "sparc.inst.fpu_arith",
                          _enc("fmuld %f0, %f2, %f4"), in0=f64_bits(-3.5), in1=f64_bits(4.0), exp0=f64_bits(-14.0)))
    fp_cases.append(_case("thk_fdivd", "fp.v7.arith_d.fdivd", "sparc.inst.fpu_arith",
                          _enc("fdivd %f0, %f2, %f4"), in0=f64_bits(22.0), in1=f64_bits(8.0), exp0=f64_bits(2.75)))

    # FMOVs / FNEGs / FABSs + FiTOs/d, FsTOd, FdTOs, FsTOi, FdTOi
    sb.add_thunk("thk_fp_cvt", [
        "\tld\t[%o0 + 4], %f0",        # int32 -12345
        "\tfitod\t%f0, %f2",            # -12345.0
        "\tfdtos\t%f2, %f4",            # -12345.0f
        "\tfabss\t%f4, %f4",            # +12345.0f
        "\tfnegs\t%f4, %f5",            # -12345.0f
        "\tfmovs\t%f5, %f6",
        "\tfstod\t%f6, %f8",            # -12345.0
        "\tfdtoi\t%f8, %f10",           # int32 -12345
        "\tst\t%g0, [%o0 + 24]",
        "\tst\t%f10, [%o0 + 28]",
        "\tretl", "\tnop",
    ])
    fp_cases.append(_case("thk_fp_cvt", "fp.v7.cvt.chain", "sparc.inst.fpu_arith",
                          _enc("fitod %f0, %f2"), in0=(-12345) & MASK32, exp0=(-12345) & MASK32))

    # All 16 FBfcc conditions on FCMPd (including unordered NaN!)
    fbfcc_list = ["fbn", "fbne", "fblg", "fbul", "fbl", "fbug", "fbg", "fbu",
                  "fba", "fbe", "fbue", "fbge", "fbuge", "fble", "fbule", "fbo"]
    fb_body = [
        "\tldd\t[%o0 + 0], %f0",
        "\tldd\t[%o0 + 8], %f2",
        "\tfcmpd\t%f0, %f2",
        "\tnop",                        # SPARC V7 requires >=1 insn between FCMP and FBfcc!
        "\tmov\t0, %g3",
    ]
    for i, cc in enumerate(fbfcc_list):
        bit = 1 << i
        set_bit = f"or\t%g3, 0x{bit:x}, %g3" if bit <= 0xfff else f"set\t0x{bit:x}, %g5; or %g3, %g5, %g3"
        fb_body += [
            f"\t{cc}\t1f",
            "\tnop",
            "\tba\t2f",
            "\tnop",
            f"1:\t{set_bit}",
            "2:",
        ]
    fb_body += _store_u32("%g3") + ["\tretl", "\tnop"]
    sb.add_thunk("thk_fbfcc_all", fb_body)

    def _fb_mask(rel: str) -> int:
        e = rel == "eq"; l = rel == "lt"; g = rel == "gt"; u = rel == "un"
        conds = [
            False, l or g or u, l or g, l or u, l, g or u, g, u,
            True, e, e or u, e or g, e or g or u, e or l, e or l or u, e or l or g,
        ]
        return sum((1 << i) for i, ok in enumerate(conds) if ok)

    fp_cases.append(_case("thk_fbfcc_all", "fp.v7.cmp_fbfcc.eq", "sparc.inst.fpu_cmp_fsr",
                          _enc("fcmpd %f0, %f2"), in0=f64_bits(2.0), in1=f64_bits(2.0), exp0=_fb_mask("eq")))
    fp_cases.append(_case("thk_fbfcc_all", "fp.v7.cmp_fbfcc.lt", "sparc.inst.fpu_cmp_fsr",
                          _enc("fcmpd %f0, %f2"), in0=f64_bits(1.0), in1=f64_bits(2.0), exp0=_fb_mask("lt")))
    fp_cases.append(_case("thk_fbfcc_all", "fp.v7.cmp_fbfcc.gt", "sparc.inst.fpu_cmp_fsr",
                          _enc("fcmpd %f0, %f2"), in0=f64_bits(3.0), in1=f64_bits(2.0), exp0=_fb_mask("gt")))
    fp_cases.append(_case("thk_fbfcc_all", "fp.v7.cmp_fbfcc.unord", "sparc.inst.fpu_cmp_fsr",
                          _enc("fcmpd %f0, %f2"), in0=0x7ff8000000000000, in1=f64_bits(1.0), exp0=_fb_mask("un")))

    # All 4 FSR.RD rounding modes (0=RN, 1=RZ, 2=RP, 3=RM) on 1.0f / 3.0f and -1.0f / 3.0f
    sb.add_thunk("thk_fsr_rd", [
        "\tld\t[%o0 + 44], %g1",       # scratch
        "\tld\t[%o0 + 20], %g2",       # RD mode (0..3) << 30
        "\tst\t%g2, [%g1]",
        "\tld\t[%g1], %fsr",
        "\tld\t[%o0 + 4], %f0",
        "\tld\t[%o0 + 12], %f1",
        "\tfdivs\t%f0, %f1, %f2",
        "\tst\t%g0, [%g1]",
        "\tld\t[%g1], %fsr",            # restore default RN FSR
        "\tst\t%g0, [%o0 + 24]",
        "\tst\t%f2, [%o0 + 28]",
        "\tretl", "\tnop",
    ])
    # -1.0f / 3.0f: exact = -0.3333333333... -> -0x3eaaaaaa (toward 0 / +Inf) vs -0x3eaaaaab (nearest / -Inf)
    fp_cases.append(_case("thk_fsr_rd", "fp.v7.fsr_rd.rn", "sparc.inst.fpu_cmp_fsr",
                          _enc("ld [%g1], %fsr"), in0=f32_bits(-1.0), in1=f32_bits(3.0), in2=0 << 30, exp0=0xbeaaaaab))
    fp_cases.append(_case("thk_fsr_rd", "fp.v7.fsr_rd.rz", "sparc.inst.fpu_cmp_fsr",
                          _enc("ld [%g1], %fsr"), in0=f32_bits(-1.0), in1=f32_bits(3.0), in2=1 << 30, exp0=0xbeaaaaaa))
    fp_cases.append(_case("thk_fsr_rd", "fp.v7.fsr_rd.rp", "sparc.inst.fpu_cmp_fsr",
                          _enc("ld [%g1], %fsr"), in0=f32_bits(-1.0), in1=f32_bits(3.0), in2=2 << 30, exp0=0xbeaaaaaa))
    fp_cases.append(_case("thk_fsr_rd", "fp.v7.fsr_rd.rm", "sparc.inst.fpu_cmp_fsr",
                          _enc("ld [%g1], %fsr"), in0=f32_bits(-1.0), in1=f32_bits(3.0), in2=3 << 30, exp0=0xbeaaaaab))

    # Sticky FSR.aexc flags: DZ (bit 6 = 0x40), NV (bit 9 = 0x200), NX (bit 5 = 0x20)
    sb.add_thunk("thk_fsr_aexc", [
        "\tld\t[%o0 + 44], %g1",
        "\tst\t%g0, [%g1]",
        "\tld\t[%g1], %fsr",            # clear aexc, all traps masked (TEM=0)
        "\tld\t[%o0 + 4], %f0",
        "\tld\t[%o0 + 12], %f1",
        "\tfdivs\t%f0, %f1, %f2",
        "\tst\t%fsr, [%g1]",
        "\tld\t[%g1], %g3",
        "\tand\t%g3, 0x3e0, %g3",       # aexc mask bits 9..5 (NV|OF|UF|DZ|NX)
        "\tst\t%g0, [%g1]",
        "\tld\t[%g1], %fsr",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    fp_cases.append(_case("thk_fsr_aexc", "fp.v7.fsr_aexc.dz", "sparc.inst.fpu_cmp_fsr",
                          _enc("st %fsr, [%g1]"), in0=f32_bits(1.0), in1=f32_bits(0.0), exp0=0x040))
    fp_cases.append(_case("thk_fsr_aexc", "fp.v7.fsr_aexc.nv", "sparc.inst.fpu_cmp_fsr",
                          _enc("st %fsr, [%g1]"), in0=f32_bits(0.0), in1=f32_bits(0.0), exp0=0x200))
    fp_cases.append(_case("thk_fsr_aexc", "fp.v7.fsr_aexc.nx", "sparc.inst.fpu_cmp_fsr",
                          _enc("st %fsr, [%g1]"), in0=f32_bits(1.0), in1=f32_bits(3.0), exp0=0x020))

    sb.add_group("fp.v7", CAP_SPARC_V7 | CAP_SPARC_FPU, 0, 0, fp_cases)

    # =========================================================================
    # 8. cpu.v8 — SPARC V8 UMUL/SMUL/UDIV/SDIV (+ saturation!), SWAP, STBAR
    # =========================================================================
    v8_cases: list[dict] = []

    for mnem in ("umulcc", "smulcc"):
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 4], %g1",
            "\tld\t[%o0 + 12], %g2",
            f"\t{mnem}\t%g1, %g2, %g3",
            "\trd\t%y, %g4",
            "\tst\t%g4, [%o0 + 24]",
            "\tst\t%g3, [%o0 + 28]",
            "\tretl", "\tnop",
        ])
    v8_cases.append(_case("thk_umulcc", "cpu.v8.mul.umul", "sparc.inst.v8_muldiv",
                          _enc("umulcc %g1, %g2, %g3"), in0=0xffffffff, in1=0xffffffff,
                          exp0=0xffffffff * 0xffffffff))
    v8_cases.append(_case("thk_smulcc", "cpu.v8.mul.smul_neg", "sparc.inst.v8_muldiv",
                          _enc("smulcc %g1, %g2, %g3"), in0=(-100000) & MASK32, in1=50000,
                          exp0=(-5000000000) & MASK64))

    for mnem in ("udivcc", "sdivcc"):
        sb.add_thunk(f"thk_{mnem}", [
            "\tld\t[%o0 + 0], %g1",        # Y (high 32 bits of dividend)
            "\tld\t[%o0 + 4], %g2",        # low 32 bits of dividend
            "\tld\t[%o0 + 12], %g5",       # divisor
            "\twr\t%g1, 0, %y",
            "\tnop; nop; nop",
            f"\t{mnem}\t%g2, %g5, %g3",
            "\tmov\t%o7, %g5",
            "\tcall\t_sparc_read_icc",
            "\tnop",
            "\tmov\t%g5, %o7",
        ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])

    # Normal 64/32 UDIV & SDIV
    v8_cases.append(_case("thk_udivcc", "cpu.v8.div_sat.udiv_64", "sparc.inst.v8_muldiv",
                          _enc("udivcc %g2, %g5, %g3"), in0=0x0000000100000000, in1=4,
                          exp0=(_icc_nz(0x40000000) << 32) | 0x40000000))
    # UDIV overflow saturates to 0xFFFFFFFF with V=1, N=1!
    v8_cases.append(_case("thk_udivcc", "cpu.v8.div_sat.udiv_ovf", "sparc.inst.v8_muldiv",
                          _enc("udivcc %g2, %g5, %g3"), in0=0x0000000200000000, in1=2,
                          exp0=((ICC_N | ICC_V) << 32) | 0xffffffff))
    # SDIV negative normal: (-7) / 3 = -2 (0xfffffffe)
    v8_cases.append(_case("thk_sdivcc", "cpu.v8.div_sat.sdiv_neg", "sparc.inst.v8_muldiv",
                          _enc("sdivcc %g2, %g5, %g3"), in0=(-7) & MASK64, in1=3,
                          exp0=(ICC_N << 32) | ((-2) & MASK32)))
    # SDIV positive overflow (-2147483648 / -1 -> saturates to 0x7FFFFFFF with V=1!)
    v8_cases.append(_case("thk_sdivcc", "cpu.v8.div_sat.sdiv_ovf_pos", "sparc.inst.v8_muldiv",
                          _enc("sdivcc %g2, %g5, %g3"), in0=(-0x80000000) & MASK64, in1=(-1) & MASK32,
                          exp0=(ICC_V << 32) | 0x7fffffff))
    # SDIV negative overflow (-0x100000000 / 1 -> saturates to 0x80000000 with N=1, V=1!)
    v8_cases.append(_case("thk_sdivcc", "cpu.v8.div_sat.sdiv_ovf_neg", "sparc.inst.v8_muldiv",
                          _enc("sdivcc %g2, %g5, %g3"), in0=(-0x100000000) & MASK64, in1=1,
                          exp0=((ICC_N | ICC_V) << 32) | 0x80000000))

    # SWAP & STBAR
    sb.add_thunk("thk_v8_swap", [
        "\tld\t[%o0 + 44], %g1",
        "\tset\t0x11223344, %g2",
        "\tst\t%g2, [%g1 + 32]",
        "\tset\t0xaabbccdd, %g3",
        "\tstbar",
        "\tswap\t[%g1 + 32], %g3",      # g3 = 0x11223344, mem = 0xaabbccdd
        "\tld\t[%g1 + 32], %g4",        # g4 = 0xaabbccdd
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    v8_cases.append(_case("thk_v8_swap", "cpu.v8.swap_stbar.0", "sparc.inst.v8_muldiv",
                          _enc("swap [%g1], %g3"), exp0=(0xaabbccdd << 32) | 0x11223344))

    sb.add_group("cpu.v8", CAP_SPARC_V7 | CAP_SPARC_V8_MULDIV, 0, 0, v8_cases)

    # 9. cpu.v8_fsqrt (FSQRTs, FSQRTd)
    sb.add_thunk("thk_fsqrts", [
        "\tld\t[%o0 + 4], %f0", "\tfsqrts\t%f0, %f2",
        "\tst\t%g0, [%o0 + 24]", "\tst\t%f2, [%o0 + 28]", "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_fsqrtd", [
        "\tldd\t[%o0 + 0], %f0", "\tfsqrtd\t%f0, %f2",
        "\tstd\t%f2, [%o0 + 24]", "\tretl", "\tnop",
    ])
    sb.add_group("cpu.v8_fsqrt", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_V8_FSQRT, 0, 0, [
        _case("thk_fsqrts", "cpu.v8.fsqrt.s", "sparc.inst.v8_fpu",
              _enc("fsqrts %f0, %f2"), in0=f32_bits(25.0), exp0=f32_bits(5.0)),
        _case("thk_fsqrtd", "cpu.v8.fsqrt.d", "sparc.inst.v8_fpu",
              _enc("fsqrtd %f0, %f2"), in0=f64_bits(6.25), exp0=f64_bits(2.5)),
    ])

    # 10. cpu.v8_fsmuld (FSMULD: exact single*single -> double; omitted on MicroSPARC I!)
    sb.add_thunk("thk_fsmuld", [
        "\tld\t[%o0 + 4], %f0",
        "\tld\t[%o0 + 12], %f1",
        "\tfsmuld\t%f0, %f1, %f2",
        "\tstd\t%f2, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_group("cpu.v8_fsmuld", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_V8_FSMULD, 0, 0, [
        _case("thk_fsmuld", "cpu.v8.fsmuld.0", "sparc.inst.v8_fpu",
              _enc("fsmuld %f0, %f1, %f2"),
              in0=f32_bits(16777215.0), in1=f32_bits(16777215.0),
              exp0=f64_bits(16777215.0 * 16777215.0)),
    ])

    # =========================================================================
    # 11. cpu.v9 — SPARC V8+ / V9 32-bit User Extensions (leaf %o/%g 64-bit!)
    # =========================================================================
    v9_cases: list[dict] = []

    sb.add_thunk("thk_v9_mulx", [
        "\tldx\t[%o0 + 0], %g1",
        "\tldx\t[%o0 + 8], %g2",
        "\tmulx\t%g1, %g2, %g3",
        "\tstx\t%g3, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_v9_udivx", [
        "\tldx\t[%o0 + 0], %g1",
        "\tldx\t[%o0 + 8], %g2",
        "\tudivx\t%g1, %g2, %g3",
        "\tstx\t%g3, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_v9_sdivx", [
        "\tldx\t[%o0 + 0], %g1",
        "\tldx\t[%o0 + 8], %g2",
        "\tsdivx\t%g1, %g2, %g3",
        "\tstx\t%g3, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_v9_shiftx_popc", [
        "\tldx\t[%o0 + 0], %g1",       # 0x8000000000000001
        "\tsllx\t%g1, 4, %g2",          # 0x0000000000000010
        "\tsrax\t%g1, 60, %g3",         # 0xfffffffffffffff8
        "\tsrlx\t%g3, 4, %g4",          # 0x0fffffffffffffff
        "\tpopc\t%g4, %g5",             # 60 bits set!
        "\tadd\t%g2, %g5, %g3",         # 0x10 + 60 = 0x4c (76)
        "\tstx\t%g3, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    v9_cases.append(_case("thk_v9_mulx", "cpu.v9.alu64.mulx", "sparc.inst.v9_int64",
                          _enc("mulx %g1, %g2, %g3"), in0=0x123456789, in1=0xabcdef01,
                          exp0=(0x123456789 * 0xabcdef01) & MASK64))
    v9_cases.append(_case("thk_v9_udivx", "cpu.v9.alu64.udivx", "sparc.inst.v9_int64",
                          _enc("udivx %g1, %g2, %g3"), in0=0x1000000000000000, in1=0x100000,
                          exp0=0x0000010000000000))
    v9_cases.append(_case("thk_v9_sdivx", "cpu.v9.alu64.sdivx", "sparc.inst.v9_int64",
                          _enc("sdivx %g1, %g2, %g3"), in0=(-1000000000000) & MASK64, in1=7,
                          exp0=(-142857142857) & MASK64))
    v9_cases.append(_case("thk_v9_shiftx_popc", "cpu.v9.alu64.shiftx_popc", "sparc.inst.v9_int64",
                          _enc("popc %g4, %g5"), in0=0x8000000000000001, exp0=76))

    # V9 LDX/STX/LDSW, CAS (hit + miss), RDCCR/WRCCR
    sb.add_thunk("thk_v9_mem64_cas", [
        "\tld\t[%o0 + 44], %g1",       # scratch
        "\tset\t0x80000005, %g2",
        "\tst\t%g2, [%g1 + 0]",
        "\tldsw\t[%g1 + 0], %g3",       # 64-bit sign-extend -> 0xffffffff80000005
        "\tsrlx\t%g3, 32, %g4",         # 0xffffffff
        "\t/* CAS hit: [g1+8] == 0x1111 -> swap to 0x2222 */",
        "\tadd\t%g1, 8, %g1",
        "\tset\t0x1111, %g2", "\tst\t%g2, [%g1]",
        "\tset\t0x2222, %g3",
        "\tcas\t[%g1], %g2, %g3",       # g3 = old (0x1111), mem = 0x2222
        "\t/* CAS miss: expected 0x9999 != 0x2222 -> mem unchanged, returns 0x2222 */",
        "\tset\t0x9999, %g2",
        "\tset\t0x3333, %g5",
        "\tcas\t[%g1], %g2, %g5",       # g5 = 0x2222, mem still 0x2222
        "\tsll\t%g5, 16, %g5",
        "\tor\t%g3, %g5, %g3",          # 0x22221111
        "\t/* RDCCR / WRCCR round-trip */",
        "\tmov\t0x5a, %g2",
        "\twr\t%g2, 0, %ccr",
        "\trd\t%ccr, %g2",
        "\tset\t0xff00, %g5",
        "\tand\t%g4, %g5, %g4",         # 0xff00
        "\tor\t%g4, %g2, %g4",          # 0xff5a
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    v9_cases.append(_case("thk_v9_mem64_cas", "cpu.v9.mem64_cas.0", "sparc.inst.v9_int64",
                          _enc("cas [%g1], %g2, %g3"), exp0=(0xff5a << 32) | 0x22221111))

    # V9 MOVcc (%icc & %xcc), MOVr, BPcc, BPr
    sb.add_thunk("thk_v9_mov_br", [
        "\tmov\t0, %g3",
        "\tmov\t5, %g1",
        "\tcmp\t%g1, 5",
        "\tmove\t%icc, 0x11, %g3",      # g3 = 0x11
        "\tmovne\t%icc, 0x99, %g3",     # untouched
        "\tmovrz\t%g0, 0x22, %g2",      # g2 = 0x22
        "\tmovrnz\t%g1, 0x44, %g4",     # g4 = 0x44
        "\tadd\t%g3, %g2, %g3",         # 0x33
        "\tadd\t%g3, %g4, %g3",         # 0x77
        "\tbrz\t%g0, 1f",
        "\tnop",
        "\tmov\t0, %g3",
        "1:\tcmp\t%g1, 2",
        "\tbg,pt\t%icc, 2f",
        "\tnop",
        "\tmov\t0, %g3",
        "2:",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    v9_cases.append(_case("thk_v9_mov_br", "cpu.v9.mov_br.0", "sparc.inst.v9_pred",
                          _enc("move %icc, 7, %g3"), exp0=0x77))

    # V9 FP: FMOVcc, FMOVr, FsTOx/FxTOd/FdTOx
    sb.add_thunk("thk_v9_fp9", [
        "\tldx\t[%o0 + 0], %g1",       # 0x0000000500000000 (21474836480)
        "\tld\t[%o0 + 44], %g2",
        "\tstx\t%g1, [%g2]",
        "\tldd\t[%g2], %f0",
        "\tfxtod\t%f0, %f2",            # double(21474836480.0)
        "\tfdtox\t%f2, %f4",            # back to int64!
        "\tfmovd\t%f4, %f6",
        "\tcmp\t%g0, %g0",
        "\tfmovde\t%icc, %f6, %f8",
        "\tfmovrdnz\t%g1, %f8, %f10",
        "\tstd\t%f10, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    v9_cases.append(_case("thk_v9_fp9", "cpu.v9.fp9.cvt64_fmov", "sparc.inst.v9_pred",
                          _enc("fxtod %f0, %f2"), in0=0x0000000500000000, exp0=0x0000000500000000))

    sb.add_group("cpu.v9", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_V9, 0, 0, v9_cases)

    # =========================================================================
    # 11b. cpu.sparclite — Fujitsu SPARClite MB8693x (SCAN, DIVScc)
    # =========================================================================
    sb.add_thunk("thk_slite_scan", [
        "\tld\t[%o0 + 4], %g1",
        "\tld\t[%o0 + 12], %g2",
        "\tscan\t%g1, %g2, %g3",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    sb.add_thunk("thk_slite_divscc", [
        "\tld\t[%o0 + 0], %g1",        # initial Y
        "\tld\t[%o0 + 4], %g2",        # dividend lo
        "\tld\t[%o0 + 12], %g5",       # divisor
        "\twr\t%g1, 0, %y", "\tnop; nop; nop",
        "\tandcc\t%g0, %g0, %g0",       # N=0, V=0 -> true sign = 0 (+)
        "\tdivscc\t%g2, %g5, %g3",
        "\trd\t%y, %g4",
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    sb.add_group("cpu.sparclite", CAP_SPARC_V7 | CAP_SPARC_SPARCLITE, 0, 0, [
        _case("thk_slite_scan", "cpu.sparclite.scan.0", "sparc.inst.sparclite",
              _enc("scan %g1, %g2, %g3"), in0=0x00080000, in1=0, exp0=12),
        _case("thk_slite_divscc", "cpu.sparclite.divscc.0", "sparc.inst.sparclite",
              _enc("divscc %g2, %g5, %g3"), in0=0x00000005_80000000, in1=3,
              exp0=(0x00000008 << 32) | 0x00000008),  # (5<<1|1) - 3 = 8
    ])

    # =========================================================================
    # 11c. cpu.leon3 — LEON3 SPARC V8e (CASA ASI 10 User Data)
    # =========================================================================
    sb.add_thunk("thk_leon3_casa", [
        "\tld\t[%o0 + 44], %g1",
        "\tset\t0x12345678, %g2",
        "\tst\t%g2, [%g1]",
        "\tset\t0x87654321, %g3",
        "\tcasa\t[%g1] 10, %g2, %g3",   # hit: g3=0x12345678, mem=0x87654321
        "\tset\t0xdeadbeef, %g2",
        "\tset\t0x11111111, %g4",
        "\tcasa\t[%g1] 10, %g2, %g4",   # miss: g4=0x87654321, mem unchanged
    ] + _store_u64("%g4", "%g3") + ["\tretl", "\tnop"])
    sb.add_group("cpu.leon3", CAP_SPARC_V7 | CAP_SPARC_LEON3, 0, 0, [
        _case("thk_leon3_casa", "cpu.leon3.casa.0", "sparc.inst.leon3",
              _enc("casa [%g1] 10, %g2, %g3"), exp0=(0x87654321 << 32) | 0x12345678),
    ])

    # =========================================================================
    # 11d. fp.quad — 128-bit IEEE 754 Quad-Precision FPU
    # =========================================================================
    # Arithmetic + 113-bit significand precision check: (1.0q + 2^-70q) - 1.0q == 2^-70q!
    sb.add_thunk("thk_fp_quad_arith", [
        "\tldd\t[%o0 + 0], %f0",       # a (double)
        "\tldd\t[%o0 + 8], %f2",       # b (double)
        "\tfdtoq\t%f0, %f4",
        "\tfdtoq\t%f2, %f8",
        "\tfaddq\t%f4, %f8, %f12",      # a + b in 128-bit quad
        "\tfsubq\t%f12, %f4, %f12",     # (a + b) - a == b ONLY with > 70-bit significand!
        "\tfqtod\t%f12, %f0",
        "\tstd\t%f0, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_fp_quad_muldiv_sqrt", [
        "\tldd\t[%o0 + 0], %f0",       # 9.0
        "\tldd\t[%o0 + 8], %f2",       # 4.0
        "\tfdtoq\t%f0, %f4",
        "\tfdtoq\t%f2, %f8",
        "\tfmulq\t%f4, %f8, %f12",      # 36.0q
        "\tfsqrtq\t%f12, %f12",         # 6.0q
        "\tfdivq\t%f12, %f8, %f12",     # 1.5q
        "\tfqtod\t%f12, %f0",
        "\tstd\t%f0, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_fp_quad_cmp", [
        "\tldd\t[%o0 + 0], %f0",
        "\tldd\t[%o0 + 8], %f2",
        "\tfdtoq\t%f0, %f4",
        "\tfdtoq\t%f2, %f8",
        "\tfcmpq\t%f4, %f8", "\tnop",
        "\tmov\t0, %g3",
        "\tfbe\t1f; nop; ba 2f; nop", "1:\tor %g3, 1, %g3",
        "2:\tfbl\t3f; nop; ba 4f; nop", "3:\tor %g3, 2, %g3",
        "4:\tfbg\t5f; nop; ba 6f; nop", "5:\tor %g3, 4, %g3",
        "6:\tfbu\t7f; nop; ba 8f; nop", "7:\tor %g3, 8, %g3",
        "8:",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    sb.add_group("fp.quad", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_FPU_QUAD, 0, 0, [
        _case("thk_fp_quad_arith", "fp.quad.arith.prec113", "sparc.inst.fpu_quad",
              _enc("faddq %f4, %f8, %f12"),
              in0=f64_bits(1.0), in1=f64_bits(2.0 ** -70), exp0=f64_bits(2.0 ** -70)),
        _case("thk_fp_quad_muldiv_sqrt", "fp.quad.arith.muldiv_sqrt", "sparc.inst.fpu_quad",
              _enc("fsqrtq %f12, %f12"),
              in0=f64_bits(9.0), in1=f64_bits(4.0), exp0=f64_bits(1.5)),
        _case("thk_fp_quad_cmp", "fp.quad.cmp.lt", "sparc.inst.fpu_quad",
              _enc("fcmpq %f4, %f8"), in0=f64_bits(1.5), in1=f64_bits(2.5), exp0=2),
        _case("thk_fp_quad_cmp", "fp.quad.cmp.unord", "sparc.inst.fpu_quad",
              _enc("fcmpq %f4, %f8"), in0=0x7ff8000000000000, in1=f64_bits(1.0), exp0=8),
    ])

    # =========================================================================
    # 11e. cpu.vis1 — UltraSPARC VIS 1 SIMD
    # =========================================================================
    sb.add_thunk("thk_vis1_logic", [
        "\tldd\t[%o0 + 0], %f0",
        "\tldd\t[%o0 + 8], %f2",
        "\tfzero\t%f4",
        "\tfone\t%f6",
        "\tfand\t%f0, %f2, %f8",
        "\tfor\t%f8, %f4, %f8",
        "\tfxor\t%f8, %f6, %f8",        # ~(a & b)
        "\tfnot1\t%f8, %f8",            # (a & b)
        "\tstd\t%f8, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_vis1_padd_sub", [
        "\tldd\t[%o0 + 0], %f0",
        "\tldd\t[%o0 + 8], %f2",
        "\tfpadd16\t%f0, %f2, %f4",     # 4 x 16-bit wrapping lanes!
        "\tfpsub32\t%f4, %f2, %f6",     # 2 x 32-bit lanes!
        "\tstd\t%f6, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_vis1_merge_align", [
        "\tldd\t[%o0 + 0], %f0",       # 0x01020304_05060708
        "\tldd\t[%o0 + 8], %f2",       # 0x090a0b0c_0d0e0f10
        "\tmov\t3, %g1",
        "\talignaddr\t%g1, %g0, %g2",   # GSR.align = 3, g2 = 0
        "\tfaligndata\t%f0, %f2, %f4",  # bytes [3..10] = 0x04050607_08090a0b!
        "\tstd\t%f4, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_vis1_cmp_pdist", [
        "\tldd\t[%o0 + 0], %f0",       # lanes: 0x0010, 0x0005, 0x0020, 0x0005
        "\tldd\t[%o0 + 8], %f2",       # lanes: 0x0008, 0x0005, 0x0030, 0x0005
        "\tfcmpgt16\t%f0, %f2, %g3",    # lane 3(bit3): 16>8(1), lane 2: 5>5(0), lane 1: 32>48(0), lane 0: 5>5(0) -> 8
        "\tfcmpeq16\t%f0, %f2, %g4",    # lane 2(bit2) & lane 0(bit0) -> 5
        "\tfzero\t%f4",
        "\tpdist\t%f0, %f2, %f4",       # |16-8| + |32-48| = 8 + 16 = 24 (0x18)!
        "\tld\t[%o0 + 44], %g1",
        "\tstd\t%f4, [%g1]",
        "\tld\t[%g1 + 4], %g5",         # 24
        "\tsll\t%g3, 16, %g3",
        "\tsll\t%g4, 8, %g4",
        "\tor\t%g3, %g4, %g3",
        "\tor\t%g3, %g5, %g3",          # 0x00080518
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])

    # FPADD16(0xffff_0001_7fff_0002, 0x0002_0003_0001_0004) = 0x0001_0004_8000_0006
    # FPSUB32(0x00010004_80000006, 0x00020003_00010004) = 0xffff0001_7fff0002
    sb.add_group("cpu.vis1", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_VIS1, 0, 0, [
        _case("thk_vis1_logic", "cpu.vis1.logic.0", "sparc.inst.vis",
              _enc("fand %f0, %f2, %f8"),
              in0=0xf0f0a5a512345678, in1=0x0ff0ff00ffff00ff,
              exp0=0xf0f0a5a512345678 & 0x0ff0ff00ffff00ff),
        _case("thk_vis1_padd_sub", "cpu.vis1.padd_sub.0", "sparc.inst.vis",
              _enc("fpadd16 %f0, %f2, %f4"),
              in0=0xffff00017fff0002, in1=0x0002000300010004,
              exp0=0xffff00017fff0002),
        _case("thk_vis1_merge_align", "cpu.vis1.align.0", "sparc.inst.vis",
              _enc("faligndata %f0, %f2, %f4"),
              in0=0x0102030405060708, in1=0x090a0b0c0d0e0f10,
              exp0=0x0405060708090a0b),
        _case("thk_vis1_cmp_pdist", "cpu.vis1.cmp_pdist.0", "sparc.inst.vis",
              _enc("pdist %f0, %f2, %f4"),
              in0=0x0010000500200005, in1=0x0008000500300005,
              exp0=0x00080518),
    ])

    # =========================================================================
    # 11f. cpu.vis2 — UltraSPARC III+ VIS 2 (BMASK / BSHUFFLE / EDGE8N)
    # =========================================================================
    sb.add_thunk("thk_vis2_bshuffle", [
        "\tldd\t[%o0 + 0], %f0",       # 0x01020304_05060708 (bytes 0..7)
        "\tldd\t[%o0 + 8], %f2",       # 0x11121314_15161718 (bytes 8..15)
        "\tld\t[%o0 + 20], %g1",       # mask 0x0f1e2d3c -> pick bytes 0,15,1,14,2,13,3,12!
        "\tbmask\t%g1, %g0, %g2",
        "\tbshuffle\t%f0, %f2, %f4",
        "\tstd\t%f4, [%o0 + 24]",
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_vis2_edge", [
        "\tmov\t2, %g1",
        "\tmov\t5, %g2",
        "\tedge8n\t%g1, %g2, %g3",      # bits for bytes 2..5 (MSB=byte 0) -> 0x3c!
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    sb.add_group("cpu.vis2", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_VIS2, 0, 0, [
        _case("thk_vis2_bshuffle", "cpu.vis2.bshuffle.0", "sparc.inst.vis",
              _enc("bshuffle %f0, %f2, %f4"),
              in0=0x0102030405060708, in1=0x1112131415161718, in2=0x0f1e2d3c,
              exp0=0x0118021703160415),
        _case("thk_vis2_edge", "cpu.vis2.edge8n.0", "sparc.inst.vis",
              _enc("edge8n %g1, %g2, %g3"), exp0=0x3c),
    ])

    # =========================================================================
    # 12. trap.user — Illegal opcode, Unaligned LD, TADDccTV tag overflow
    # =========================================================================
    sb.add_thunk("thk_tr_ill", ["\t.word\t0x81f00000", "\tretl", "\tnop"])
    sb.add_thunk("thk_tr_unalign", [
        "\tld\t[%o0 + 44], %g1",
        "\tld\t[%g1 + 1], %g2",         # misaligned word load -> tt=7 / SIGBUS
        "\tretl", "\tnop",
    ])
    sb.add_thunk("thk_tr_taddtv", [
        "\tmov\t1, %g1",
        "\tmov\t2, %g2",
        "\ttaddcctv\t%g1, %g2, %g3",    # tag bits != 0 -> tt=0x0a / SIGEMT!
        "\tretl", "\tnop",
    ])
    sb.add_group("trap.user", CAP_SPARC_V7 | CAP_SPARC_TRAPS, 0, 0, [
        _case("thk_tr_ill", "trap.user.exc.unimp", "sparc.behav.traps",
              0x81f00000, exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
        _case("thk_tr_unalign", "trap.user.exc.unalign_ld", "sparc.behav.traps",
              _enc("ld [%g1 + 1], %g2"), exp0=0x07, exp_trap=OG_TRAP_UNALIGN),
    ])

    # 13. trap.v8 — UDIV / SDIV divide-by-zero (tt=0x2a / SIGFPE)
    sb.add_thunk("thk_tr_udiv0", [
        "\twr\t%g0, 0, %y", "\tnop; nop; nop",
        "\tmov\t7, %g1",
        "\tudiv\t%g1, %g0, %g2",
        "\tretl", "\tnop",
    ])
    sb.add_group("trap.v8", CAP_SPARC_V7 | CAP_SPARC_V8_MULDIV | CAP_SPARC_TRAPS, 0, 0, [
        _case("thk_tr_udiv0", "trap.v8.div0.udiv", "sparc.behav.traps",
              _enc("udiv %g1, %g0, %g2"), exp0=0x2a, exp_trap=OG_TRAP_ARITH),
    ])

    # =========================================================================
    # 14. cpu.sup — Bare-metal Supervisor Mode (PSR, WIM, TBR, ASI, Window Traps, TA, EF=0)
    # =========================================================================
    sup_cases: list[dict] = []

    # Check PSR (S=1, ET=1), TBR == 0, WIM != 0, and ASI 11 (Supervisor Data) LDA/STA round-trip
    sb.add_thunk("thk_sup_regs_asi", [
        "\tld\t[%o0 + 44], %g1",
        "\tmov\t0, %g3",
        "\trd\t%psr, %g2",
        "\tand\t%g2, 0xa0, %g4",        # S(0x80) | ET(0x20) == 0xa0
        "\tcmp\t%g4, 0xa0", "\tbne\t1f; nop", "\tor\t%g3, 1, %g3",
        "1:\trd\t%tbr, %g2",
        "\tset\t0xfffff000, %g4",
        "\tandcc\t%g2, %g4, %g0",
        "\tbne\t2f; nop", "\tor\t%g3, 2, %g3",
        "2:\trd\t%wim, %g2",
        "\tcmp\t%g2, 0", "\tbe\t3f; nop", "\tor\t%g3, 4, %g3",
        "3:\tset\t0x5a5ac3c3, %g2",
        "\tsta\t%g2, [%g1] 11",         # ASI 11 = Supervisor Data
        "\tlda\t[%g1] 11, %g4",
        "\tcmp\t%g4, %g2", "\tbne\t4f; nop", "\tor\t%g3, 8, %g3",
        "4:",
    ] + _store_u32("%g3") + ["\tretl", "\tnop"])
    sup_cases.append(_case("thk_sup_regs_asi", "cpu.sup.regs_asi.0", "sparc.inst.sup",
                           _enc("rd %psr, %g2"), exp0=0x0f))

    # Verify our deep 16-level recursion actually triggered BOTH hardware window overflow & underflow!
    sb.add_thunk("thk_sup_win_traps", [
        "\tsave\t%sp, -96, %sp",
        "\tset\tog_win_ovf_cnt, %l0", "\tst\t%g0, [%l0]",
        "\tset\tog_win_unf_cnt, %l1", "\tst\t%g0, [%l1]",
        "\tmov\t16, %o0",
        "\tcall\tthk_rec_sum",          # 16 deep -> forces >=9 overflows & >=9 underflows!
        "\tnop",
        "\tld\t[%l0], %l2",             # ovf_cnt > 0
        "\tld\t[%l1], %l3",             # unf_cnt > 0
        "\tmov\t%o0, %l4",              # 136
        "\tcmp\t%l2, 0", "\tble\t1f; nop", "\tor\t%l4, 0x100, %l4",
        "1:\tcmp\t%l3, 0", "\tble\t2f; nop", "\tor\t%l4, 0x200, %l4",
        "2:\tst\t%g0, [%i0 + 24]",
        "\tst\t%l4, [%i0 + 28]",
        "\tret", "\trestore",
    ])
    sup_cases.append(_case("thk_sup_win_traps", "cpu.sup.win_traps.ovf_unf", "sparc.inst.sup",
                           _enc("save %sp, -96, %sp"), exp0=0x300 | 136))

    # Software trap TA 8 (tt = 0x88) and FP_DISABLED (EF=0 -> tt = 0x04)
    sb.add_thunk("thk_sup_ta8", ["\tta\t8", "\tretl", "\tnop"])
    sb.add_thunk("thk_sup_fp_dis", [
        "\trd\t%psr, %g1",
        "\tset\t0x1000, %g2",
        "\tandn\t%g1, %g2, %g1",        # clear PSR.EF!
        "\twr\t%g1, 0, %psr",
        "\tnop; nop; nop",
        "\tfadds\t%f0, %f0, %f0",       # MUST trap fp_disabled (tt = 0x04)!
        "\tretl", "\tnop",
    ])
    sup_cases.append(_case("thk_sup_ta8", "cpu.sup.traps_priv.ta8", "sparc.inst.sup",
                           _enc("ta 8"), exp0=0x88, exp_trap=OG_TRAP_OTHER))
    sup_cases.append(_case("thk_sup_fp_dis", "cpu.sup.traps_priv.fp_disabled", "sparc.inst.sup",
                           _enc("fadds %f0, %f0, %f0"), exp0=0x04, exp_trap=OG_TRAP_FEN))
    sup_cases.append(_case("thk_tr_taddtv", "cpu.sup.traps_priv.taddcctv", "sparc.behav.traps",
                           _enc("taddcctv %g1, %g2, %g3"), exp0=0x0a, exp_trap=OG_TRAP_ARITH))

    sb.add_group("cpu.sup", CAP_SPARC_V7 | CAP_SPARC_SUP | CAP_SPARC_TRAPS, 0, 1, sup_cases)

    # =========================================================================
    # 15. guard.* — Cross-Generation Must-Trap, Ignored-NOP, and Repurposed Checks
    # =========================================================================
    # Ignored / Architectural-NOP on V7/V8: STBAR (rd %asr15, %g0 = 0x8143c000) MUST NOT trap!
    sb.add_thunk("thk_sp_stbar_nop", [
        "\tmov\t0x5a, %g1",
        "\t.word\t0x8143c000",          # STBAR (NOP on V7, store barrier on V8/V9)
    ] + _store_u32("%g1") + ["\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_umul",   ["\tumul\t%g0, %g0, %g1", "\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_udiv",   ["\tmov\t1, %g1", "\tudiv\t%g1, %g1, %g2", "\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_fsmuld", ["\tfsmuld\t%f0, %f0, %f2", "\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_mulx",   ["\tmulx\t%g0, %g0, %g1", "\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_popc",   ["\tpopc\t%g0, %g1", "\tretl", "\tnop"])
    sb.add_thunk("thk_sp_g_op2c",   ["\t.word\t0x83600001", "\tretl", "\tnop"])  # SCAN(SPARClite) / MOVcc(V9)
    sb.add_thunk("thk_sp_g_fzero",  ["\tfzero\t%f0", "\tretl", "\tnop"])

    sb.add_group("guard.stbar_nop", CAP_SPARC_V7, 0, 0, [
        _case("thk_sp_stbar_nop", "guard.stbar_nop.0", "sparc.behav.gen_guard",
              0x8143c000, exp0=0x5a),
    ])
    sb.add_group("guard.no_v8", CAP_SPARC_V7 | CAP_SPARC_TRAPS, CAP_SPARC_V8_MULDIV, 0, [
        _case("thk_sp_g_umul", "guard.no_v8.umul", "sparc.behav.gen_guard",
              _enc("umul %g0, %g0, %g1"), exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
        _case("thk_sp_g_udiv", "guard.no_v8.udiv", "sparc.behav.gen_guard",
              _enc("udiv %g1, %g1, %g2"), exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
    ])
    # Unimplemented FPop (FSMULD on V7 / MicroSPARC I) raises fp_exception tt=0x08 (SIGFPE), not tt=0x02!
    sb.add_group("guard.no_fsmuld", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_TRAPS, CAP_SPARC_V8_FSMULD, 0, [
        _case("thk_sp_g_fsmuld", "guard.no_fsmuld.0", "sparc.behav.gen_guard",
              _enc("fsmuld %f0, %f0, %f2"), exp0=0x08, exp_trap=OG_TRAP_ARITH),
    ])
    sb.add_group("guard.no_v9", CAP_SPARC_V7 | CAP_SPARC_TRAPS, CAP_SPARC_V9, 0, [
        _case("thk_sp_g_mulx", "guard.no_v9.mulx", "sparc.behav.gen_guard",
              _enc("mulx %g0, %g0, %g1"), exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
        _case("thk_sp_g_popc", "guard.no_v9.popc", "sparc.behav.gen_guard",
              _enc("popc %g0, %g1"), exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
    ])
    # Repurposed op=2, op3=0x2C: SCAN on SPARClite, MOVcc on V9 -> MUST trap illegal on V7/V8!
    sb.add_group("guard.op2c_ill", CAP_SPARC_V7 | CAP_SPARC_TRAPS, CAP_SPARC_V9 | CAP_SPARC_SPARCLITE, 0, [
        _case("thk_sp_g_op2c", "guard.op2c_ill.0", "sparc.behav.gen_guard",
              0x83600001, exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
    ])
    sb.add_group("guard.no_vis1", CAP_SPARC_V7 | CAP_SPARC_FPU | CAP_SPARC_TRAPS, CAP_SPARC_VIS1, 0, [
        _case("thk_sp_g_fzero", "guard.no_vis1.fzero", "sparc.behav.gen_guard",
              _enc("fzero %f0"), exp0=0x02, exp_trap=OG_TRAP_ILLEGAL),
    ])

    cov = load_coverage("sparc")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "sparc",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
