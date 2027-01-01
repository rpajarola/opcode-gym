"""
Motorola 88000 (MC88100 & MC88110) test suite generator for opcode-gym (MIT License).

Emits m88k assembly defining:
  - m88k_detect_priv(struct og_cpu_info *info) using ldcr r, pid (ARN + VN)
  - Compact per-instruction thunks for integer ALU, carry, logic, mul/div,
    bitfields, ff1/ff0, memory/scaled/xmem, branches/.n delay slots, IEEE-754
    SFU1 single/double FP, 88110-only instructions, and hardware traps.
  - struct og_case / og_group / og_suite tables (32-bit big-endian ABI).
"""

from __future__ import annotations

import os
import random
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import MASK32, MASK64, f32_bits, f64_bits, int32_values, sext
from gen.fpmodel import (
    RND_CHOPPED,
    RND_MINUS,
    RND_NORMAL,
    RND_PLUS,
    alpha_cvttq,
    ieee_arith_alpha,
    ieee_t_decode,
    round_to_int,
)
from tools.asm.m88k import M88kAssembler
from tools.coverage import compute_counts, load_coverage

# Capability bits
CAP_M88K_BASE = 1 << 0
CAP_M88K_FPU = 1 << 1
CAP_M88K_88110 = 1 << 2
CAP_M88K_TRAPS = 1 << 7

# Quirk bits
QUIRK_88100_DIV_NEG_TRAPS = 1 << 0

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_UNALIGN = 3
OG_TRAP_OTHER = 7


def _encode_one(insn: str) -> int:
    a = M88kAssembler()
    a.add_source(".text\n\t" + insn + "\n")
    img = a.assemble()
    return struct.unpack_from(">I", img.data, 0)[0]


def _m88k_cmp(a: int, b: int) -> int:
    """MC88100/88110 cmp bit vector (MC88100 UM §3.3)."""
    ua, ub = a & MASK32, b & MASK32
    sa, sb = sext(ua, 32), sext(ub, 32)
    res = 0
    if ua == ub:
        res |= 1 << 2   # eq
    else:
        res |= 1 << 3   # ne
    if sa > sb:
        res |= 1 << 4   # gt
    if sa <= sb:
        res |= 1 << 5   # le
    if sa < sb:
        res |= 1 << 6   # lt
    if sa >= sb:
        res |= 1 << 7   # ge
    if ua > ub:
        res |= 1 << 8   # hi
    if ua <= ub:
        res |= 1 << 9   # ls
    if ua < ub:
        res |= 1 << 10  # lo
    if ua >= ub:
        res |= 1 << 11  # hs
    return res


def _bf_mask(w: int, o: int) -> int:
    width = 32 if w == 0 else w
    return (((1 << width) - 1) << o) & MASK32


def _bf_clr(s1: int, w: int, o: int) -> int:
    return (s1 & ~_bf_mask(w, o)) & MASK32


def _bf_set(s1: int, w: int, o: int) -> int:
    return (s1 | _bf_mask(w, o)) & MASK32


def _bf_extu(s1: int, w: int, o: int) -> int:
    width = 32 if w == 0 else w
    val = (s1 & MASK32) >> o
    if width >= 32:
        return val & MASK32
    return val & ((1 << width) - 1)


def _bf_ext(s1: int, w: int, o: int) -> int:
    width = 32 if w == 0 else w
    if width == 32 or (w == 0) or (o + width >= 32):
        return (sext(s1, 32) >> o) & MASK32
    raw = (s1 & MASK32) >> o
    return sext(raw, width) & MASK32


def _bf_mak(s1: int, w: int, o: int) -> int:
    width = 32 if w == 0 else w
    mask = MASK32 if width == 32 else ((1 << width) - 1)
    return ((s1 & mask) << o) & MASK32


def _bf_rot(s1: int, o: int) -> int:
    o &= 31
    s1 &= MASK32
    if o == 0:
        return s1
    return ((s1 >> o) | (s1 << (32 - o))) & MASK32


def _ff1(x: int) -> int:
    x &= MASK32
    for bit in range(31, -1, -1):
        if (x >> bit) & 1:
            return bit
    return 32


def _ff0(x: int) -> int:
    x &= MASK32
    for bit in range(31, -1, -1):
        if ((x >> bit) & 1) == 0:
            return bit
    return 32


def _f32_arith(op: str, a_u32: int, b_u32: int) -> int:
    """Compute IEEE-754 binary32 result via exact Fraction model."""
    af = struct.unpack(">f", struct.pack(">I", a_u32 & MASK32))[0]
    bf = struct.unpack(">f", struct.pack(">I", b_u32 & MASK32))[0]
    res_t = ieee_arith_alpha(op, True, f64_bits(af), f64_bits(bf), RND_NORMAL)
    res_f = struct.unpack("<d", struct.pack("<Q", res_t))[0]
    return f32_bits(res_f)


def _f64_arith(op: str, a_u64: int, b_u64: int) -> int:
    return ieee_arith_alpha(op, False, a_u64, b_u64, RND_NORMAL)


def _m88k_fcmp_bits(a_u64: int, b_u64: int, include_interval: bool = False) -> int:
    va, _ = ieee_t_decode(a_u64)
    vb, _ = ieee_t_decode(b_u64)
    # MC88100 UM p. 3-51 fcmp:
    #   bit 0 = nc, bit 1 = cp, bit 2 = eq, bit 3 = ne,
    #   bit 4 = gt, bit 5 = le, bit 6 = lt, bit 7 = ge,
    #   bit 8 = ou (rS1 < 0 || rS1 > rS2), bit 9 = ib (0 <= rS1 <= rS2),
    #   bit 10 = in (0 < rS1 < rS2), bit 11 = ob (rS1 <= 0 || rS1 >= rS2)
    #   (bits 8..11 are all 0 if rS2 < 0)
    res = 1 << 1  # cp (comparable)
    if va == vb:
        res |= 1 << 2
    else:
        res |= 1 << 3
    if va > vb:
        res |= 1 << 4
    if va <= vb:
        res |= 1 << 5
    if va < vb:
        res |= 1 << 6
    if va >= vb:
        res |= 1 << 7
    if include_interval and vb >= 0:
        if va < 0 or va > vb:
            res |= 1 << 8   # ou
        if 0 <= va <= vb:
            res |= 1 << 9   # ib
        if 0 < va < vb:
            res |= 1 << 10  # in
        if va <= 0 or va >= vb:
            res |= 1 << 11  # ob
    return res


def _f32_to_f64_bits(u32: int) -> int:
    f = struct.unpack(">f", struct.pack(">I", u32 & MASK32))[0]
    return f64_bits(f)


def _f64_to_f32_bits(u64: int) -> int:
    f = struct.unpack("<d", struct.pack("<Q", u64 & MASK64))[0]
    return f32_bits(f)


def _f_mixed_arith(op: str, td: str, t1: str, t2: str, a_bits: int, b_bits: int) -> int:
    a64 = _f32_to_f64_bits(a_bits) if t1 == "s" else a_bits
    b64 = _f32_to_f64_bits(b_bits) if t2 == "s" else b_bits
    res64 = ieee_arith_alpha(op, td == "s", a64, b64, RND_NORMAL)
    return _f64_to_f32_bits(res64) if td == "s" else res64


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
        "opcode": opcode,
        "in0": in0 & MASK64,
        "in1": in1 & MASK64,
        "in2": in2 & MASK64,
        "exp0": exp0 & MASK64,
        "exp_trap": exp_trap,
        "quirk_mask": quirk_mask,
        "quirk_exp0": quirk_exp0 & MASK64,
    }


def _san(s: str) -> str:
    return s.replace(".", "_").replace("/", "_")


class M88kSuiteBuilder:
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
            "name": name,
            "req_caps": req_caps,
            "excl_caps": excl_caps,
            "flags": flags,
            "cases": cases,
        })

    def emit_asm(self, cov_counts: dict[str, int]) -> str:
        lines = [
            "/* Generated by arch/m88k/gen_suite.py (MIT License). */",
            "",
            ".text",
            _M88K_DETECT_PRIV_ASM,
            "",
        ]
        for name, body in self.thunks.items():
            lines.append(".align 2")
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 3")
        arch_lbl = self.intern("m88k")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        # Case tables (struct og_case: 80 bytes on 32-bit targets: 8*u64 + 3*ptr + 4B pad)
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

        # Group table (struct og_group: 40 bytes on 32-bit: 4*u64 + 2*ptr)
        lines.append(".align 3")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.long {self.strings[g['name']]}, og_cases_{gi}")
        lines.append("")

        # Suite root struct (48 bytes on 32-bit: 5*u64 + 2*ptr)
        lines.append(".align 3")
        lines.append(".globl og_m88k_suite")
        lines.append("og_m88k_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.long {arch_lbl}, og_groups")
        lines.append("")
        return "\n".join(lines) + "\n"


_M88K_DETECT_PRIV_ASM = """
/*
 * m88k_detect_priv(r2 = struct og_cpu_info *info)
 * Reads cr0 (PID): ARN = bits 15:8 (0=MC88100, 1=MC88110), VN = bits 7:1.
 */
.align 2
.globl m88k_detect_priv
m88k_detect_priv:
	subu	r31, r31, 16
	st	r1, r31, 0
	st	r25, r31, 4
	bsr	1f
1:	or.u	r25, r0, hi16(1b - _image_start)
	or	r25, r25, lo16(1b - _image_start)
	subu	r25, r1, r25

	ldcr	r3, pid				/* r3 = PID */
	extu	r4, r3, 8<8>			/* r4 = ARN (0=88100, 1=88110) */
	extu	r5, r3, 7<1>			/* r5 = VN (mask revision) */

	/* raw_id0 = PID (+16..+23), raw_id1 = PSR (+24..+31) */
	st	r0, r2, 16
	st	r3, r2, 20
	ldcr	r6, psr
	st	r0, r2, 24
	st	r6, r2, 28
	/* mask_rev = VN (+40..+47) */
	st	r0, r2, 40
	st	r5, r2, 44
	/* word_bits = 32 (+48..+55), endian_be = 1 (+56..+63) */
	st	r0, r2, 48
	or	r6, r0, 32
	st	r6, r2, 52
	st	r0, r2, 56
	or	r6, r0, 1
	st	r6, r2, 60
	/* arch_name (+64) */
	ldaddr	r6, str_arch_m88k
	st	r6, r2, 64

	/* Base caps = CAP_M88K_BASE | CAP_M88K_FPU (0x3) */
	or	r6, r0, 3
	or	r7, r0, 1			/* quirks: QUIRK_88100_DIV_NEG_TRAPS */
	ldaddr	r8, str_cpu_mc88100
	cmp	r9, r4, 1
	bb0	eq, r9, 2f
	/* MC88110 */
	or	r6, r6, 4			/* CAP_M88K_88110 */
	or	r7, r0, r0			/* quirks = 0 */
	ldaddr	r8, str_cpu_mc88110
2:
	st	r0, r2, 0
	st	r6, r2, 4			/* caps */
	st	r0, r2, 8
	st	r7, r2, 12			/* quirks */
	st	r8, r2, 68			/* cpu_name */

	ld	r1, r31, 0
	ld	r25, r31, 4
	addu	r31, r31, 16
	jmp	r1

.rodata
str_arch_m88k:    .asciz "m88k"
str_cpu_mc88100:  .asciz "mc88100"
str_cpu_mc88110:  .asciz "mc88110"
.text
"""


def build_m88k_suite(seed: int = 0x88100110) -> tuple[str, dict]:
    rng = random.Random(seed)
    sb = M88kSuiteBuilder()
    vals = int32_values(rng, extra=16)

    def add_bin32_thunk(mnem: str) -> tuple[str, int]:
        tname = f"thk_r_{_san(mnem)}"
        ins = f"{mnem} r5, r3, r4"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4",
            "\tld\tr4, r2, 12",
            f"\t{ins}",
            "\tst\tr0, r2, 24",
            "\tst\tr5, r2, 28",
            "\tjmp\tr1",
        ])
        return tname, op

    # 1. Integer ALU & Compare & Carry
    alu_cases = []
    def _ovf_add32(a: int, b: int) -> bool:
        sa, sb_ = sext(a, 32), sext(b, 32)
        return sa + sb_ != sext(sa + sb_, 32)
    def _ovf_sub32(a: int, b: int) -> bool:
        sa, sb_ = sext(a, 32), sext(b, 32)
        return sa - sb_ != sext(sa - sb_, 32)

    alu_ops = [
        ("addu", "m88k.inst.addu_subu", lambda a, b: (a + b) & MASK32, None),
        ("subu", "m88k.inst.addu_subu", lambda a, b: (a - b) & MASK32, None),
        ("add",  "m88k.inst.add_sub",   lambda a, b: (a + b) & MASK32, _ovf_add32),
        ("sub",  "m88k.inst.add_sub",   lambda a, b: (a - b) & MASK32, _ovf_sub32),
        ("cmp",  "m88k.inst.cmp",       _m88k_cmp, None),
    ]
    for mnem, spec, sem, ovf in alu_ops:
        tname, op = add_bin32_thunk(mnem)
        pairs = [
            (0, 0), (0, 1), (1, 0), (1, 1),
            (0x7fffffff, 0), (0x7fffffff, 1), (0x80000000, 1),
            (0xffffffff, 1), (0xffffffff, 0xffffffff),
            (0x12345678, 0x87654321),
        ] + [(rng.choice(vals), rng.choice(vals)) for _ in range(12)]
        n = 0
        for a, b in pairs:
            if ovf and ovf(a, b):
                continue
            alu_cases.append(_case(tname, f"int.alu.{mnem}.{n}", spec, op, in0=a, in1=b, exp0=sem(a, b)))
            n += 1

    # Immediate forms: addu, subu, add, sub, cmp (unsigned 16-bit IMM16)
    for mnem, spec, imm, sem, ovf in [
        ("addu", "m88k.inst.addu_subu", 0x1234, lambda a: (a + 0x1234) & MASK32, None),
        ("subu", "m88k.inst.addu_subu", 0x1234, lambda a: (a - 0x1234) & MASK32, None),
        ("add",  "m88k.inst.add_sub",   0x1234, lambda a: (a + 0x1234) & MASK32, lambda a: _ovf_add32(a, 0x1234)),
        ("sub",  "m88k.inst.add_sub",   0x1234, lambda a: (a - 0x1234) & MASK32, lambda a: _ovf_sub32(a, 0x1234)),
        ("cmp",  "m88k.inst.cmp",       0x1234, lambda a: _m88k_cmp(a, 0x1234),  None),
    ]:
        tname = f"thk_imm_{mnem}"
        ins = f"{mnem} r5, r3, {imm}"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4",
            f"\t{ins}",
            "\tst\tr0, r2, 24",
            "\tst\tr5, r2, 28",
            "\tjmp\tr1",
        ])
        n = 0
        for a in [0, 0x1234, 0x1233, 0x1235, 0x7fffe000, 0x80002000, 0x80000000, 0xffffffff]:
            if ovf and ovf(a):
                continue
            alu_cases.append(_case(tname, f"int.alu.{mnem}_imm.{n}", spec, op, in0=a, in1=imm, exp0=sem(a)))
            n += 1

    # 64-bit carry propagation via addu.co / addu.ci / addu.cio and subu.co / subu.ci / subu.cio
    sb.add_thunk("thk_carry_add64", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\taddu.co\tr8, r4, r6",
        "\taddu.ci\tr7, r3, r5",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    sb.add_thunk("thk_carry_sub64", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\tsubu.co\tr8, r4, r6",
        "\tsubu.ci\tr7, r3, r5",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    # Chained .cio: (in0_lo + in1_lo) -> C -> (in0_hi + in1_hi + C) via .cio -> C -> (in2_lo + 0 + C) via .ci
    sb.add_thunk("thk_carry_addu_cio", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\tld\tr9, r2, 20",
        "\taddu.co\tr8, r4, r6",
        "\taddu.cio\tr7, r3, r5",
        "\taddu.ci\tr10, r9, r0",
        "\txor\tr7, r7, r10",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    sb.add_thunk("thk_carry_subu_cio", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\tld\tr9, r2, 20",
        "\tsubu.co\tr8, r4, r6",
        "\tsubu.cio\tr7, r3, r5",
        "\tsubu.ci\tr10, r9, r0",
        "\txor\tr7, r7, r10",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    # Signed carry ops: add.co -> add.cio -> add.ci and sub.co -> sub.cio -> sub.ci (non-overflowing)
    sb.add_thunk("thk_carry_add_signed", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\tld\tr9, r2, 20",
        "\tadd.co\tr8, r4, r6",
        "\tadd.cio\tr7, r3, r5",
        "\tadd.ci\tr10, r9, r0",
        "\txor\tr7, r7, r10",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    sb.add_thunk("thk_carry_sub_signed", [
        "\tld\tr3, r2, 0",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 8",
        "\tld\tr6, r2, 12",
        "\tld\tr9, r2, 20",
        "\tsub.co\tr8, r4, r6",
        "\tsub.cio\tr7, r3, r5",
        "\tsub.ci\tr10, r9, r0",
        "\txor\tr7, r7, r10",
        "\tst\tr7, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    for idx, (a, b) in enumerate([
        (0x00000001ffffffff, 0x0000000000000001),
        (0xffffffffffffffff, 0x0000000000000001),
        (0x123456789abcdef0, 0xfedcba9876543210),
    ]):
        alu_cases.append(_case("thk_carry_add64", f"int.alu.carry.add.{idx}", "m88k.inst.carry_ops",
                               _encode_one("addu.co r8, r4, r6"), in0=a, in1=b, exp0=(a + b) & MASK64))
        alu_cases.append(_case("thk_carry_sub64", f"int.alu.carry.sub.{idx}", "m88k.inst.carry_ops",
                               _encode_one("subu.co r8, r4, r6"), in0=a, in1=b, exp0=(a - b) & MASK64))
    # addu.cio / subu.cio carry-through-all-1s/0s (word2 = 0x100)
    # 0xffffffff_ffffffff + 0x00000000_00000001 -> r8=0, C=1; r7=0, C=1; r10=0x101 -> hi=0x101, lo=0
    alu_cases.append(_case("thk_carry_addu_cio", "int.alu.carry.addu_cio.0", "m88k.inst.carry_ops",
                           _encode_one("addu.cio r7, r3, r5"),
                           in0=0xffffffffffffffff, in1=0x0000000000000001, in2=0x100,
                           exp0=0x0000010100000000))
    # 0x00000000_00000000 - 0x00000000_00000001 -> r8=0xffffffff, C=0; r7=0xffffffff, C=0; r10=0x0ff -> hi=0xffffffff^0xff=0xffffff00, lo=0xffffffff
    alu_cases.append(_case("thk_carry_subu_cio", "int.alu.carry.subu_cio.0", "m88k.inst.carry_ops",
                           _encode_one("subu.cio r7, r3, r5"),
                           in0=0x0000000000000000, in1=0x0000000000000001, in2=0x100,
                           exp0=0xffffff00ffffffff))
    # Signed carry chain:
    # add.co: -1 + 2 = +1 (C=1, no signed ovf); add.cio: -1 + 0 + C(1) = 0 (C=1, no signed ovf); add.ci: 0x100 + 0 + C(1) = 0x101
    alu_cases.append(_case("thk_carry_add_signed", "int.alu.carry_signed.add.0", "m88k.inst.carry_ops",
                           _encode_one("add.cio r7, r3, r5"),
                           in0=0xffffffffffffffff, in1=0x0000000000000002, in2=0x100,
                           exp0=0x0000010100000001))
    # sub.co: 1 - 2 = -1 (borrow -> C=0, no signed ovf); sub.cio: 0 - 0 - 1 = -1 (C=0); sub.ci: 0x100 - 0 - 1 = 0xff -> hi=-1^0xff=0xffffff00, lo=0xffffffff
    alu_cases.append(_case("thk_carry_sub_signed", "int.alu.carry_signed.sub.0", "m88k.inst.carry_ops",
                           _encode_one("sub.cio r7, r3, r5"),
                           in0=0x0000000000000001, in1=0x0000000000000002, in2=0x100,
                           exp0=0xffffff00ffffffff))
    # sub.co no borrow: 5 - 2 = 3 (C=1); sub.cio: 10 - 3 - 0 = 7 (C=1); sub.ci: 0x100 - 0 - 0 = 0x100 -> hi=7^0x100=0x107, lo=3
    alu_cases.append(_case("thk_carry_sub_signed", "int.alu.carry_signed.sub.1", "m88k.inst.carry_ops",
                           _encode_one("sub.cio r7, r3, r5"),
                           in0=0x0000000a00000005, in1=0x0000000300000002, in2=0x100,
                           exp0=0x0000010700000003))
    sb.add_group("int.alu", CAP_M88K_BASE, 0, 0, alu_cases)

    # 2. Logical ops
    logic_cases = []
    for mnem, sem in [
        ("and",   lambda a, b: a & b),
        ("and.c", lambda a, b: a & (~b & MASK32)),
        ("or",    lambda a, b: a | b),
        ("or.c",  lambda a, b: a | (~b & MASK32)),
        ("xor",   lambda a, b: a ^ b),
        ("xor.c", lambda a, b: a ^ (~b & MASK32)),
    ]:
        tname, op = add_bin32_thunk(mnem)
        for idx, (a, b) in enumerate([
            (0, 0), (0xffffffff, 0x5555aaaa), (0x01234567, 0xfedcba98),
            (rng.choice(vals), rng.choice(vals)), (rng.choice(vals), rng.choice(vals)),
        ]):
            logic_cases.append(_case(tname, f"int.logic.{_san(mnem)}.{idx}", "m88k.inst.logic",
                                     op, in0=a, in1=b, exp0=sem(a, b) & MASK32))

    # All 8 logical immediate forms (Table 3-2):
    # and/and.u fill untouched halfword with 1s (preserve); mask/mask.u fill with 0s (clear).
    for idx, (mnem, imm, src, exp) in enumerate([
        ("and",    0x0ff0, 0x12345678, 0x12340670),
        ("and.u",  0x0ff0, 0x12345678, 0x02305678),
        ("mask",   0x0ff0, 0x12345678, 0x00000670),
        ("mask.u", 0x0ff0, 0x12345678, 0x02300000),
        ("xor",    0x0ff0, 0x12345678, 0x12345988),
        ("xor.u",  0x0ff0, 0x12345678, 0x1dc45678),
        ("or",     0x0ff0, 0x12345678, 0x12345ff8),
        ("or.u",   0xabcd, 0x00001234, 0xabcd1234),
    ]):
        tname = f"thk_limm_{_san(mnem)}"
        ins = f"{mnem} r5, r3, 0x{imm:04x}"
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4", f"\t{ins}", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
        ])
        logic_cases.append(_case(tname, f"int.logic.imm.{_san(mnem)}", "m88k.inst.logic",
                                 _encode_one(ins), in0=src, in1=imm, exp0=exp))
    sb.add_group("int.logic", CAP_M88K_BASE, 0, 0, logic_cases)

    # 3. Multiply & Divide (non-trapping positive/unsigned, reg & imm16)
    md_cases = []
    t_mul, op_mul = add_bin32_thunk("mul")
    t_divu, op_divu = add_bin32_thunk("divu")
    t_div, op_div = add_bin32_thunk("div")
    for idx, (a, b) in enumerate([
        (0, 0), (1, 1), (7, 6), (0x10000, 0x10000), (0xffffffff, 0xffffffff),
        (0x12345, 0x6789), (0x80000000, 3),
    ]):
        md_cases.append(_case(t_mul, f"int.muldiv.mul.{idx}", "m88k.inst.mul",
                              op_mul, in0=a, in1=b, exp0=(a * b) & MASK32))
    sb.add_thunk("thk_mul_imm", [
        "\tld\tr3, r2, 4", "\tmul\tr5, r3, 0x1234", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    for idx, a in enumerate([0, 1, 7, 0x10000, 0xffffffff]):
        md_cases.append(_case("thk_mul_imm", f"int.muldiv.mul_imm.{idx}", "m88k.inst.mul",
                              _encode_one("mul r5, r3, 0x1234"), in0=a, in1=0x1234, exp0=(a * 0x1234) & MASK32))
    for idx, (a, b) in enumerate([
        (0, 1), (100, 7), (0xffffffff, 2), (0x80000000, 0x10000), (0xffffffff, 0xffffffff),
    ]):
        md_cases.append(_case(t_divu, f"int.muldiv.divu.{idx}", "m88k.inst.divu",
                              op_divu, in0=a, in1=b, exp0=(a // b) & MASK32))
    sb.add_thunk("thk_divu_imm", [
        "\tld\tr3, r2, 4", "\tdivu\tr5, r3, 7", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    for idx, a in enumerate([0, 7, 100, 0x80000000, 0xffffffff]):
        md_cases.append(_case("thk_divu_imm", f"int.muldiv.divu_imm.{idx}", "m88k.inst.divu",
                              _encode_one("divu r5, r3, 7"), in0=a, in1=7, exp0=(a // 7) & MASK32))
    # Positive signed div (valid on both 88100 and 88110!)
    for idx, (a, b) in enumerate([(0, 1), (100, 7), (0x7fffffff, 3), (42, 42)]):
        md_cases.append(_case(t_div, f"int.muldiv.div.{idx}", "m88k.inst.div",
                              op_div, in0=a, in1=b, exp0=(a // b) & MASK32))
    sb.add_thunk("thk_div_imm", [
        "\tld\tr3, r2, 4", "\tdiv\tr5, r3, 7", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    for idx, a in enumerate([0, 7, 100, 0x7fffffff]):
        md_cases.append(_case("thk_div_imm", f"int.muldiv.div_imm.{idx}", "m88k.inst.div",
                              _encode_one("div r5, r3, 7"), in0=a, in1=7, exp0=(a // 7) & MASK32))
    sb.add_group("int.muldiv", CAP_M88K_BASE | CAP_M88K_FPU, 0, 0, md_cases)

    # 4. Bitfields (immediate & register) + ff1/ff0
    bf_cases = []
    for mnem, fn, w, o in [
        ("clr",  lambda s: _bf_clr(s, 8, 8),  8, 8),
        ("set",  lambda s: _bf_set(s, 8, 12), 8, 12),
        ("ext",  lambda s: _bf_ext(s, 8, 16), 8, 16),
        ("extu", lambda s: _bf_extu(s, 8, 16), 8, 16),
        ("mak",  lambda s: _bf_mak(s, 8, 12), 8, 12),
        ("rot",  lambda s: _bf_rot(s, 13),    0, 13),
    ]:
        tname = f"thk_bfi_{mnem}"
        ins = f"{mnem} r5, r3, {w}<{o}>" if mnem != "rot" else f"rot r5, r3, {o}"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4", f"\t{ins}", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
        ])
        for idx, a in enumerate([0, 0xffffffff, 0x0189abcd, 0xf0f055aa]):
            bf_cases.append(_case(tname, f"int.bitfield.{mnem}_imm.{idx}", "m88k.inst.bitfield_imm",
                                  op, in0=a, exp0=fn(a)))

    # W5 = 0 special forms (MC88100 §3.3.1: 32-bit ASR/LSR/LSL/clr/set)
    for mnem, o, fn, samples in [
        ("ext",  4, lambda s: _bf_ext(s, 0, 4),  [0x80000010, 0x70000010, 0xffffffff]),
        ("extu", 4, lambda s: _bf_extu(s, 0, 4), [0x80000010, 0xffffffff]),
        ("mak",  4, lambda s: _bf_mak(s, 0, 4),  [0x12345678, 0xffffffff]),
        ("clr",  8, lambda s: _bf_clr(s, 0, 8),  [0x12345678, 0xffffffff]),
        ("set",  8, lambda s: _bf_set(s, 0, 8),  [0x00000078, 0x00000000]),
    ]:
        tname = f"thk_bfw0_{mnem}"
        ins = f"{mnem} r5, r3, 0<{o}>"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4", f"\t{ins}", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
        ])
        for idx, a in enumerate(samples):
            bf_cases.append(_case(tname, f"int.bitfield.w0_shift.{mnem}.{idx}", "m88k.inst.bitfield_imm",
                                  op, in0=a, exp0=fn(a)))

    # Register bitfields: s2 encodes w5 in bits 9:5, o5 in bits 4:0
    for mnem, fn in [
        ("clr",  lambda a, w, o: _bf_clr(a, w, o)),
        ("set",  lambda a, w, o: _bf_set(a, w, o)),
        ("ext",  lambda a, w, o: _bf_ext(a, w, o)),
        ("extu", lambda a, w, o: _bf_extu(a, w, o)),
        ("mak",  lambda a, w, o: _bf_mak(a, w, o)),
        ("rot",  lambda a, w, o: _bf_rot(a, o)),
    ]:
        tname, op = add_bin32_thunk(mnem)
        for idx, (a, w, o) in enumerate([
            (0x89abcdef, 8, 4), (0x89abcdef, 12, 16), (0x000000ff, 0, 8), (0xffffffff, 4, 28),
        ]):
            s2 = ((w & 31) << 5) | (o & 31)
            bf_cases.append(_case(tname, f"int.bitfield.{mnem}_reg.{idx}", "m88k.inst.bitfield_reg",
                                  op, in0=a, in1=s2, exp0=fn(a, w, o)))

    for mnem, fn in [("ff1", _ff1), ("ff0", _ff0)]:
        tname = f"thk_bf_{mnem}"
        ins = f"{mnem} r5, r3"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4", f"\t{ins}", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
        ])
        for idx, a in enumerate([0, 1, 0x80000000, 0x00010000, 0xfffffffe, 0xffffffff]):
            bf_cases.append(_case(tname, f"int.bitfield.{mnem}.{idx}", "m88k.inst.ff1_ff0",
                                  op, in0=a, exp0=fn(a)))
    sb.add_group("int.bitfield", CAP_M88K_BASE, 0, 0, bf_cases)

    # 5. Memory loads/stores (big-endian), scaled lda, and atomic xmem
    mem_cases = []
    # Store 0x81828384 at scratch+0 and load back with ld.b, ld.bu, ld.h, ld.hu, ld
    for mnem, cid, off, exp in [
        ("ld.b",  "mem.loadstore.ld_b.0",  0, 0xffffff81),
        ("ld.bu", "mem.loadstore.ld_bu.0", 0, 0x00000081),
        ("ld.h",  "mem.loadstore.ld_h.0",  0, 0xffff8182),
        ("ld.hu", "mem.loadstore.ld_hu.0", 2, 0x00008384),
        ("ld",    "mem.loadstore.ld.0",    0, 0x81828384),
    ]:
        tname = f"thk_mem_{_san(mnem)}"
        ins = f"{mnem} r5, r3, {off}"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 44",       # scratch ptr
            "\tld\tr4, r2, 4",        # value to store
            "\tst\tr4, r3, 0",
            f"\t{ins}",
            "\tst\tr0, r2, 24",
            "\tst\tr5, r2, 28",
            "\tjmp\tr1",
        ])
        mem_cases.append(_case(tname, cid, "m88k.inst.ld_st", op, in0=0x81828384, exp0=exp))

    sb.add_thunk("thk_mem_ld_d", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r2, 0",
        "\tld\tr5, r2, 4",
        "\tst.d\tr4, r3, 16",
        "\tld.d\tr6, r3, 16",
        "\tst\tr6, r2, 24",
        "\tst\tr7, r2, 28",
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_ld_d", "mem.loadstore.ld_d.0", "m88k.inst.ld_st",
                           _encode_one("ld.d r6, r3, 16"), in0=0x0123456789abcdef, exp0=0x0123456789abcdef))

    # st.b / st.h into a word (big-endian)
    sb.add_thunk("thk_mem_st_bh", [
        "\tld\tr3, r2, 44",
        "\tst\tr0, r3, 64",
        "\tor\tr4, r0, 0xaa",
        "\tst.b\tr4, r3, 64",
        "\tor\tr4, r0, 0xbb",
        "\tst.b\tr4, r3, 65",
        "\tor\tr4, r0, 0xccdd",
        "\tst.h\tr4, r3, 66",
        "\tld\tr5, r3, 64",
        "\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_st_bh", "mem.loadstore.st_bh.0", "m88k.inst.ld_st",
                           _encode_one("st.h r4, r3, 66"), exp0=0xaabbccdd))

    # Indexed unscaled & scaled load/store + lda.b / lda.h / lda.d
    sb.add_thunk("thk_mem_idx_rw", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r2, 4",
        "\tor\tr6, r0, 72",
        "\tst\tr4, r3, r6",            # unscaled st at +72
        "\tld\tr5, r3, r6",            # unscaled ld at +72
        "\tor\tr7, r0, 20",            # scaled word index 20 -> +80
        "\tst\tr5, r3[r7]",            # scaled st at +80
        "\tld\tr8, r3[r7]",            # scaled ld at +80
        "\tor\tr9, r0, 41",            # scaled halfword index 41 -> +82 (lo half of +80)
        "\tld.hu\tr10, r3[r9]",
        "\txor\tr8, r8, r10",
        "\tst\tr0, r2, 24",
        "\tst\tr8, r2, 28",
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_idx_rw", "mem.loadstore.indexed_scaled.rw", "m88k.inst.ld_st",
                           _encode_one("ld r8, r3[r7]"), in0=0x12345678, exp0=0x12345678 ^ 0x5678))

    for mnem, scale, cid in [
        ("lda.b", 1, "mem.loadstore.indexed_scaled.lda_b"),
        ("lda.h", 2, "mem.loadstore.indexed_scaled.lda_h"),
        ("lda.d", 8, "mem.loadstore.indexed_scaled.lda_d"),
    ]:
        tname = f"thk_mem_{_san(mnem)}"
        ins = f"{mnem} r5, r3[r4]"
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4",
            "\tld\tr4, r2, 12",
            f"\t{ins}",
            "\tst\tr0, r2, 24",
            "\tst\tr5, r2, 28",
            "\tjmp\tr1",
        ])
        mem_cases.append(_case(tname, cid, "m88k.inst.ld_st",
                               _encode_one(ins), in0=0x1000, in1=7, exp0=0x1000 + 7 * scale))

    sb.add_thunk("thk_mem_lda_scaled", [
        "\tld\tr3, r2, 4",
        "\tld\tr4, r2, 12",
        "\tlda\tr5, r3[r4]",          # r3 + 4 * r4
        "\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_lda_scaled", "mem.loadstore.lda_scaled.0", "m88k.inst.ld_st",
                           _encode_one("lda r5, r3[r4]"), in0=0x1000, in1=7, exp0=0x101c))

    sb.add_thunk("thk_mem_xmem", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r2, 4",            # initial mem
        "\tld\tr5, r2, 12",           # new reg val
        "\tst\tr4, r3, 32",
        "\tor\tr6, r0, 32",
        "\txmem\tr5, r3, r6",         # r5 <-> mem[r3+32]
        "\tld\tr7, r3, 32",           # verify new mem
        "\tst\tr5, r2, 24",           # hi = old mem
        "\tst\tr7, r2, 28",           # lo = new mem
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_xmem", "mem.loadstore.xmem.0", "m88k.inst.xmem",
                           _encode_one("xmem r5, r3, r6"), in0=0x11223344, in1=0xaabbccdd, exp0=0x11223344aabbccdd))

    sb.add_thunk("thk_mem_xmem_bu", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 12",
        "\tst\tr4, r3, 40",
        "\tor\tr6, r0, 41",
        "\txmem.bu\tr5, r3, r6",      # swap byte at +41
        "\tld\tr7, r3, 40",
        "\tst\tr5, r2, 24",           # hi = old byte (zero-extended)
        "\tst\tr7, r2, 28",           # lo = updated word
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_xmem_bu", "mem.loadstore.xmem_bu.0", "m88k.inst.xmem",
                           _encode_one("xmem.bu r5, r3, r6"), in0=0x11883344, in1=0x000000fe, exp0=0x0000008811fe3344))

    sb.add_thunk("thk_mem_xmem_scaled", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r2, 4",
        "\tld\tr5, r2, 12",
        "\tst\tr4, r3, 48",
        "\tor\tr6, r0, 12",           # 12 * 4 = 48
        "\txmem\tr5, r3[r6]",         # scaled word xmem
        "\tld\tr7, r3, 48",
        "\tst\tr5, r2, 24",
        "\tst\tr7, r2, 28",
        "\tjmp\tr1",
    ])
    mem_cases.append(_case("thk_mem_xmem_scaled", "mem.loadstore.xmem_scaled.0", "m88k.inst.xmem",
                           _encode_one("xmem r5, r3[r6]"), in0=0xdeadbeef, in1=0xcafebabe, exp0=0xdeadbeefcafebabe))
    sb.add_group("mem.loadstore", CAP_M88K_BASE, 0, 0, mem_cases)

    # 6. Branches & .n delay slots
    br_cases = []
    for cond, pred in [
        ("eq0", lambda a: a == 0), ("ne0", lambda a: a != 0),
        ("gt0", lambda a: sext(a, 32) > 0), ("ge0", lambda a: sext(a, 32) >= 0),
        ("lt0", lambda a: sext(a, 32) < 0), ("le0", lambda a: sext(a, 32) <= 0),
    ]:
        tname = f"thk_bcnd_{cond}"
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4",
            "\tor\tr5, r0, 1",
            f"\tbcnd\t{cond}, r3, 1f",
            "\tor\tr5, r0, 0",
            "1:\tst\tr0, r2, 24",
            "\tst\tr5, r2, 28",
            "\tjmp\tr1",
        ])
        op = _encode_one(f"bcnd {cond}, r3, .")
        for idx, a in enumerate([0, 1, 0x7fffffff, 0x80000000, 0xffffffff]):
            br_cases.append(_case(tname, f"flow.branch.bcnd.{cond}.{idx}", "m88k.inst.branches",
                                  op, in0=a, exp0=1 if pred(a) else 0))

    sb.add_thunk("thk_bb", [
        "\tld\tr3, r2, 4",
        "\tor\tr5, r0, 0",
        "\tbb1\t7, r3, 1f",
        "\tor\tr5, r5, 1",
        "1:\tbb0\t31, r3, 2f",
        "\tor\tr5, r5, 2",
        "2:\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    br_cases.append(_case("thk_bb", "flow.branch.bb.0", "m88k.inst.branches",
                          _encode_one("bb1 7, r3, ."), in0=0x80000080, exp0=2))
    br_cases.append(_case("thk_bb", "flow.branch.bb.1", "m88k.inst.branches",
                          _encode_one("bb1 7, r3, ."), in0=0x00000000, exp0=1))

    # Delay slot (.n): executes whether branch is taken OR not taken (MC88100 §3.3.2)
    sb.add_thunk("thk_delay_n", [
        "\tor\tr5, r0, 10",
        "\tbr.n\t1f",
        "\taddu\tr5, r5, 7",          # delay slot MUST run -> 17
        "\taddu\tr5, r5, 100",        # skipped!
        "1:\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    br_cases.append(_case("thk_delay_n", "flow.branch.delay_n.0", "m88k.inst.branches",
                          _encode_one("br.n ."), exp0=17))

    sb.add_thunk("thk_delay_n_notaken", [
        "\tld\tr3, r2, 4",            # r3 = 1 -> eq0 is FALSE (not taken)
        "\tor\tr5, r0, 10",
        "\tbcnd.n\teq0, r3, 1f",
        "\taddu\tr5, r5, 7",          # delay slot MUST still run -> 17
        "\taddu\tr5, r5, 100",        # fall-through runs -> 117
        "1:\tbb1.n\t1, r3, 2f",       # bit 1 of 1 is 0 -> NOT taken
        "\taddu\tr5, r5, 3",          # delay slot runs -> 120
        "\tbb0.n\t1, r3, 2f",         # bit 1 of 1 is 0 -> TAKEN
        "\taddu\tr5, r5, 5",          # delay slot runs -> 125
        "\taddu\tr5, r5, 1000",       # skipped!
        "2:\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    br_cases.append(_case("thk_delay_n_notaken", "flow.branch.delay_n.1", "m88k.inst.branches",
                          _encode_one("bcnd.n eq0, r3, ."), in0=1, exp0=125))

    # bsr (r1=PC+4), bsr.n (r1=PC+8), jsr (r1=PC+4), jsr.n (r1=PC+8), jmp.n
    sb.add_thunk("thk_bsr_jsr_n", [
        "\tmov\tr10, r1",             # save caller return address
        "\tor\tr5, r0, 0",
        "\tbsr\t1f",
        "1:\tmov\tr6, r1",            # r6 = 1:
        "\tbsr.n\t2f",                # +4: r1 = 3: (+12)
        "\taddu\tr5, r5, 1",          # +8: delay slot runs! (r5 = 1)
        "3:\taddu\tr5, r5, 1000",     # +12: skipped
        "2:\tsubu\tr7, r1, r6",       # r7 = 12
        "\taddu\tr5, r5, r7",         # r5 = 13
        "\tbsr\t4f",                  # r1 = 4:
        "4:\taddu\tr8, r1, 16",       # +0:  r8 = 5: (+16)
        "\tjsr\tr8",                  # +4:  r1 = +8, jump to 5:
        "\taddu\tr5, r5, 2000",       # +8:  skipped (not .n)
        "\tbr\t6f",                   # +12: skipped
        "5:\taddu\tr9, r1, 24",       # +16: r9 = 6: (+32 = +8 + 24)
        "\tjmp.n\tr9",                # +20: jump to 6: with delay slot
        "\taddu\tr5, r5, 2",          # +24: delay slot runs! (r5 = 15)
        "\taddu\tr5, r5, 4000",       # +28: skipped
        "6:\taddu\tr8, r1, 40",       # +32: r8 = 7: (+48 = +8 + 40)
        "\tjsr.n\tr8",                # +36: r1 = 8: (+44), jump to 7:
        "\taddu\tr5, r5, 4",          # +40: delay slot runs! (r5 = 19)
        "8:\taddu\tr5, r5, 8000",     # +44: skipped; r1 == 8:
        "7:\tsubu\tr9, r1, r8",       # +48: r1 - r8 = 44 - 48 = -4
        "\taddu\tr5, r5, r9",         # r5 = 19 - 4 = 15
        "\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr10",
    ])
    br_cases.append(_case("thk_bsr_jsr_n", "flow.branch.bsr_jsr_n.0", "m88k.inst.branches",
                          _encode_one("bsr.n ."), exp0=15))

    # Trap instructions with FALSE conditions (must NOT trap!)
    sb.add_thunk("thk_trap_notaken", [
        "\tor\tr3, r0, 1",            # bit 0 = 1, nonzero
        "\tor\tr4, r0, 0",            # bit 0 = 0
        "\tor\tr5, r0, 10",
        "\ttb0\t0, r3, 128",          # bit 0 is 1 -> no trap
        "\ttb1\t0, r4, 129",          # bit 0 is 0 -> no trap
        "\ttcnd\teq0, r3, 130",       # r3 != 0 -> no trap
        "\ttbnd\tr5, 10",             # 10 <= 10 (inclusive) -> no trap
        "\ttbnd\tr5, r5",             # 10 <= 10 (reg) -> no trap
        "\tor\tr6, r0, 0x5a5a",
        "\tst\tr0, r2, 24",
        "\tst\tr6, r2, 28",
        "\tjmp\tr1",
    ])
    br_cases.append(_case("thk_trap_notaken", "flow.branch.trap_notaken.0", "m88k.inst.traps",
                          _encode_one("tcnd eq0, r3, 130"), exp0=0x5a5a))
    sb.add_group("flow.branch", CAP_M88K_BASE, 0, 0, br_cases)

    # 7. Arch edge cases (r0 zero sink + carry-out side-effect when rD == r0)
    edge_cases = []
    sb.add_thunk("thk_r0_sink", [
        "\tld\tr3, r2, 4",
        "\taddu\tr0, r3, 123",
        "\tst\tr0, r2, 24",
        "\tst\tr0, r2, 28",
        "\tjmp\tr1",
    ])
    edge_cases.append(_case("thk_r0_sink", "arch.edge.r0_sink.0", "m88k.behav.r0_zero_sink",
                            _encode_one("addu r0, r3, 123"), in0=0x12345678, exp0=0))

    sb.add_thunk("thk_r0_carry", [
        "\tld\tr3, r2, 4",            # 0xffffffff
        "\tld\tr4, r2, 12",           # 1
        "\taddu.co\tr0, r3, r4",      # discards sum into r0, MUST set PSR.C = 1!
        "\taddu.ci\tr5, r0, r0",      # reads PSR.C -> 1
        "\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr1",
    ])
    edge_cases.append(_case("thk_r0_carry", "arch.edge.r0_carry.0", "m88k.behav.r0_zero_sink",
                            _encode_one("addu.co r0, r3, r4"), in0=0xffffffff, in1=1, exp0=1))
    sb.add_group("arch.edge", CAP_M88K_BASE, 0, 0, edge_cases)

    # 8. SFU1 Floating Point (IEEE-754 single & double)
    fp_cases = []
    f32_pairs = [
        (f32_bits(1.5), f32_bits(2.25)),
        (f32_bits(-3.0), f32_bits(0.5)),
        (f32_bits(10.0), f32_bits(3.0)),
    ]
    for opname in ("fadd", "fsub", "fmul", "fdiv"):
        tname = f"thk_fp_{opname}_s"
        ins = f"{opname}.sss r5, r3, r4"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr3, r2, 4", "\tld\tr4, r2, 12", f"\t{ins}",
            "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
        ])
        for idx, (a, b) in enumerate(f32_pairs):
            fp_cases.append(_case(tname, f"fp.ieee.{opname}_s.{idx}", "m88k.inst.fp_arith",
                                  op, in0=a, in1=b, exp0=_f32_arith(opname[1:], a, b)))

    f64_pairs = [
        (f64_bits(1.5), f64_bits(2.25)),
        (f64_bits(-123.456), f64_bits(0.125)),
        (f64_bits(1.0), f64_bits(3.0)),
    ]
    for opname in ("fadd", "fsub", "fmul", "fdiv"):
        tname = f"thk_fp_{opname}_d"
        ins = f"{opname}.ddd r8, r4, r6"
        op = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
            "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
            f"\t{ins}",
            "\tst\tr8, r2, 24", "\tst\tr9, r2, 28", "\tjmp\tr1",
        ])
        for idx, (a, b) in enumerate(f64_pairs):
            fp_cases.append(_case(tname, f"fp.ieee.{opname}_d.{idx}", "m88k.inst.fp_arith",
                                  op, in0=a, in1=b, exp0=_f64_arith(opname[1:], a, b)))

    # Mixed-precision SFU1 arithmetic (Table 3-4: .dss, .sdd, .dsd, .dds)
    sb.add_thunk("thk_fp_fadd_dss", [
        "\tld\tr4, r2, 4", "\tld\tr6, r2, 12",
        "\tfadd.dss\tr8, r4, r6",
        "\tst\tr8, r2, 24", "\tst\tr9, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fadd_dss", "fp.ieee.mixed.fadd_dss", "m88k.inst.fp_arith",
                          _encode_one("fadd.dss r8, r4, r6"),
                          in0=f32_bits(1.5), in1=f32_bits(2.25),
                          exp0=_f_mixed_arith("add", "d", "s", "s", f32_bits(1.5), f32_bits(2.25))))

    sb.add_thunk("thk_fp_fsub_sdd", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
        "\tfsub.sdd\tr8, r4, r6",
        "\tst\tr0, r2, 24", "\tst\tr8, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fsub_sdd", "fp.ieee.mixed.fsub_sdd", "m88k.inst.fp_arith",
                          _encode_one("fsub.sdd r8, r4, r6"),
                          in0=f64_bits(10.5), in1=f64_bits(3.25),
                          exp0=_f_mixed_arith("sub", "s", "d", "d", f64_bits(10.5), f64_bits(3.25))))

    sb.add_thunk("thk_fp_fmul_dsd", [
        "\tld\tr4, r2, 4",
        "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
        "\tfmul.dsd\tr8, r4, r6",
        "\tst\tr8, r2, 24", "\tst\tr9, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fmul_dsd", "fp.ieee.mixed.fmul_dsd", "m88k.inst.fp_arith",
                          _encode_one("fmul.dsd r8, r4, r6"),
                          in0=f32_bits(2.5), in1=f64_bits(1.25),
                          exp0=_f_mixed_arith("mul", "d", "s", "d", f32_bits(2.5), f64_bits(1.25))))

    sb.add_thunk("thk_fp_fdiv_dds", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr6, r2, 12",
        "\tfdiv.dds\tr8, r4, r6",
        "\tst\tr8, r2, 24", "\tst\tr9, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fdiv_dds", "fp.ieee.mixed.fdiv_dds", "m88k.inst.fp_arith",
                          _encode_one("fdiv.dds r8, r4, r6"),
                          in0=f64_bits(7.0), in1=f32_bits(2.0),
                          exp0=_f_mixed_arith("div", "d", "d", "s", f64_bits(7.0), f32_bits(2.0))))

    # fcmp.sdd (mask lower 8 ordered bits: cp/eq/ne/gt/le/lt/ge)
    sb.add_thunk("thk_fp_fcmp_d", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
        "\tfcmp.sdd\tr8, r4, r6",
        "\tmask\tr8, r8, 0x00ff",
        "\tst\tr0, r2, 24", "\tst\tr8, r2, 28", "\tjmp\tr1",
    ])
    for idx, (a, b) in enumerate([
        (f64_bits(2.0), f64_bits(2.0)),
        (f64_bits(-1.0), f64_bits(1.0)),
        (f64_bits(5.0), f64_bits(2.5)),
    ]):
        fp_cases.append(_case("thk_fp_fcmp_d", f"fp.ieee.fcmp.{idx}", "m88k.inst.fp_cmp_cvt",
                              _encode_one("fcmp.sdd r8, r4, r6"), in0=a, in1=b, exp0=_m88k_fcmp_bits(a, b)))

    # fcmp.sss (single-precision compare)
    sb.add_thunk("thk_fp_fcmp_s", [
        "\tld\tr4, r2, 4", "\tld\tr6, r2, 12",
        "\tfcmp.sss\tr8, r4, r6",
        "\tmask\tr8, r8, 0x00ff",
        "\tst\tr0, r2, 24", "\tst\tr8, r2, 28", "\tjmp\tr1",
    ])
    for idx, (a, b) in enumerate([
        (f32_bits(2.0), f32_bits(2.0)),
        (f32_bits(-1.0), f32_bits(1.0)),
        (f32_bits(5.0), f32_bits(2.5)),
    ]):
        fp_cases.append(_case("thk_fp_fcmp_s", f"fp.ieee.fcmp_s.{idx}", "m88k.inst.fp_cmp_cvt",
                              _encode_one("fcmp.sss r8, r4, r6"), in0=a, in1=b,
                              exp0=_m88k_fcmp_bits(_f32_to_f64_bits(a), _f32_to_f64_bits(b))))

    # fcmp.sdd interval bits ou(8)/ib(9)/in(10)/ob(11) (MC88100 p. 3-51)
    sb.add_thunk("thk_fp_fcmp_interval", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
        "\tfcmp.sdd\tr8, r4, r6",
        "\tmask\tr8, r8, 0x0fff",
        "\tst\tr0, r2, 24", "\tst\tr8, r2, 28", "\tjmp\tr1",
    ])
    for idx, (a, b) in enumerate([
        (f64_bits(-1.0), f64_bits(10.0)),
        (f64_bits(0.0),  f64_bits(10.0)),
        (f64_bits(5.0),  f64_bits(10.0)),
        (f64_bits(10.0), f64_bits(10.0)),
        (f64_bits(11.0), f64_bits(10.0)),
        (f64_bits(-2.0), f64_bits(-5.0)),  # rS2 < 0 -> ou/ib/in/ob all 0
    ]):
        fp_cases.append(_case("thk_fp_fcmp_interval", f"fp.ieee.fcmp_interval.{idx}", "m88k.inst.fp_cmp_cvt",
                              _encode_one("fcmp.sdd r8, r4, r6"), in0=a, in1=b,
                              exp0=_m88k_fcmp_bits(a, b, include_interval=True)))

    sb.add_thunk("thk_fp_flt_ds", [
        "\tld\tr4, r2, 4",
        "\tflt.ds\tr6, r4",
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_flt_ds", "fp.ieee.flt.0", "m88k.inst.fp_cmp_cvt",
                          _encode_one("flt.ds r6, r4"), in0=0xffffffd6, exp0=f64_bits(-42.0)))

    sb.add_thunk("thk_fp_flt_ss", [
        "\tld\tr4, r2, 4",
        "\tflt.ss\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_flt_ss", "fp.ieee.flt.1", "m88k.inst.fp_cmp_cvt",
                          _encode_one("flt.ss r6, r4"), in0=0xffffffd6, exp0=f32_bits(-42.0)))

    # int.sd and int.ss across all 4 FPCR.RM modes (bits 15:14: 0=RN, 1=RZ, 2=RM, 3=RP)
    sb.add_thunk("thk_fp_int_sd_rm", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr8, r2, 12",           # FPCR value (RM << 14)
        "\tfstcr\tr8, fpcr",
        "\tint.sd\tr6, r4",
        "\tfstcr\tr0, fpcr",          # restore default RN
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    sb.add_thunk("thk_fp_int_ss_rm", [
        "\tld\tr4, r2, 4",
        "\tld\tr8, r2, 12",
        "\tfstcr\tr8, fpcr",
        "\tint.ss\tr6, r4",
        "\tfstcr\tr0, fpcr",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    for rm_bits, rm_name, rm_model in [
        (0 << 14, "rn", RND_NORMAL),
        (1 << 14, "rz", RND_CHOPPED),
        (2 << 14, "rm", RND_MINUS),
        (3 << 14, "rp", RND_PLUS),
    ]:
        for idx, fv in enumerate([2.5, 2.3, -2.3, -2.5]):
            d64 = f64_bits(fv)
            exp = round_to_int(ieee_t_decode(d64)[0], rm_model) & MASK32
            fp_cases.append(_case("thk_fp_int_sd_rm", f"fp.ieee.int.sd_{rm_name}.{idx}", "m88k.inst.fp_cmp_cvt",
                                  _encode_one("int.sd r6, r4"), in0=d64, in1=rm_bits, exp0=exp))
        s32 = f32_bits(-2.3)
        exp_s = round_to_int(ieee_t_decode(_f32_to_f64_bits(s32))[0], rm_model) & MASK32
        fp_cases.append(_case("thk_fp_int_ss_rm", f"fp.ieee.int.ss_{rm_name}.0", "m88k.inst.fp_cmp_cvt",
                              _encode_one("int.ss r6, r4"), in0=s32, in1=rm_bits, exp0=exp_s))

    # nint.sd / nint.ss (always round-to-nearest ties-to-even)
    sb.add_thunk("thk_fp_nint_sd", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tnint.sd\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    sb.add_thunk("thk_fp_nint_ss", [
        "\tld\tr4, r2, 4",
        "\tnint.ss\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    for idx, fv in enumerate([2.5, 3.5, -2.5, -3.5]):
        d64 = f64_bits(fv)
        exp = round_to_int(ieee_t_decode(d64)[0], RND_NORMAL) & MASK32
        fp_cases.append(_case("thk_fp_nint_sd", f"fp.ieee.nint.sd.{idx}", "m88k.inst.fp_cmp_cvt",
                              _encode_one("nint.sd r6, r4"), in0=d64, exp0=exp))
    fp_cases.append(_case("thk_fp_nint_ss", "fp.ieee.nint.ss.0", "m88k.inst.fp_cmp_cvt",
                          _encode_one("nint.ss r6, r4"), in0=f32_bits(3.5), exp0=4))

    sb.add_thunk("thk_fp_trnc_sd", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\ttrnc.sd\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    sb.add_thunk("thk_fp_trnc_ss", [
        "\tld\tr4, r2, 4",
        "\ttrnc.ss\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_trnc_sd", "fp.ieee.trnc.0", "m88k.inst.fp_cmp_cvt",
                          _encode_one("trnc.sd r6, r4"), in0=f64_bits(-3.9), exp0=(-3) & MASK32))
    fp_cases.append(_case("thk_fp_trnc_ss", "fp.ieee.trnc.1", "m88k.inst.fp_cmp_cvt",
                          _encode_one("trnc.ss r6, r4"), in0=f32_bits(-3.9), exp0=(-3) & MASK32))

    # fldcr / fstcr / fxcr on FPCR (fcr63) and FPSR (fcr62)
    sb.add_thunk("thk_fp_fpcr_ops", [
        "\tor\tr3, r0, 0xc000",       # RM = 3 (RP)
        "\tfstcr\tr3, fpcr",
        "\tfldcr\tr4, fpcr",          # r4 = 0xc000
        "\tor\tr5, r0, 0x4000",       # RM = 1 (RZ)
        "\tfxcr\tr6, r5, fpcr",       # r6 = old (0xc000), fpcr = 0x4000
        "\tfldcr\tr7, fpcr",          # r7 = 0x4000
        "\tfstcr\tr0, fpcr",          # restore 0
        "\tmak\tr4, r4, 16<16>",      # r4 << 16
        "\tmask\tr6, r6, 0xffff",
        "\txor\tr4, r4, r6",          # 0xc000c000 if fldcr==fxcr_old==0xc000
        "\tst\tr4, r2, 24",           # hi = 0xc000c000
        "\tst\tr7, r2, 28",           # lo = 0x00004000
        "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fpcr_ops", "fp.ieee.fpcr.0", "m88k.inst.fp_ctrl",
                          _encode_one("fxcr r6, r5, fpcr"), exp0=0xc000c00000004000))

    sb.add_thunk("thk_fp_fpsr_ops", [
        "\tor\tr3, r0, 0x1f",         # AFINV..AFINX
        "\tfstcr\tr3, fpsr",
        "\tfldcr\tr4, fpsr",
        "\tfstcr\tr0, fpsr",          # clear fpsr
        "\tfldcr\tr5, fpsr",          # must be 0
        "\tst\tr4, r2, 24",           # hi = 0x1f
        "\tst\tr5, r2, 28",           # lo = 0
        "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_fpsr_ops", "fp.ieee.fpcr.1", "m88k.inst.fp_ctrl",
                          _encode_one("fstcr r3, fpsr"), exp0=0x0000001f00000000))

    # FPCR.RM rounding modes applied to fdiv.ddd (MC88100 §3.2.5 / §6.8.1)
    sb.add_thunk("thk_fp_fdiv_d_rm", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tld\tr6, r2, 8", "\tld\tr7, r2, 12",
        "\tld\tr10, r2, 20",          # FPCR value (RM << 14)
        "\tfstcr\tr10, fpcr",
        "\tfdiv.ddd\tr8, r4, r6",
        "\tfstcr\tr0, fpcr",          # restore RN
        "\tst\tr8, r2, 24", "\tst\tr9, r2, 28", "\tjmp\tr1",
    ])
    for rm_bits, rm_name, rm_model in [
        (0 << 14, "rn", RND_NORMAL),
        (1 << 14, "rz", RND_CHOPPED),
        (2 << 14, "rm", RND_MINUS),
        (3 << 14, "rp", RND_PLUS),
    ]:
        for idx, (num, den) in enumerate([(2.0, 3.0), (-2.0, 3.0)]):
            a64, b64 = f64_bits(num), f64_bits(den)
            exp = ieee_arith_alpha("div", False, a64, b64, rm_model)
            fp_cases.append(_case("thk_fp_fdiv_d_rm", f"fp.ieee.rm_arith.{rm_name}.{idx}", "m88k.inst.fp_ctrl",
                                  _encode_one("fdiv.ddd r8, r4, r6"), in0=a64, in1=b64, in2=rm_bits, exp0=exp))
    sb.add_group("fp.ieee", CAP_M88K_BASE | CAP_M88K_FPU, 0, 0, fp_cases)

    # 9. MC88110-only instructions (gated on CAP_M88K_88110; skipped on 88100!)
    cases_88110 = []
    sb.add_thunk("thk_88110_mulu_d", [
        "\tld\tr3, r2, 4", "\tld\tr4, r2, 12",
        "\tmulu.d\tr6, r3, r4",
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    cases_88110.append(_case("thk_88110_mulu_d", "int.88110.mulu_d.0", "m88k.inst.88110_muldiv",
                             _encode_one("mulu.d r6, r3, r4"),
                             in0=0x10000001, in1=0x00000010, exp0=0x0000000100000010))
    sb.add_thunk("thk_88110_muls", [
        "\tld\tr3, r2, 4", "\tld\tr4, r2, 12",
        "\tmuls\tr5, r3, r4",
        "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    cases_88110.append(_case("thk_88110_muls", "int.88110.muls.0", "m88k.inst.88110_muldiv",
                             _encode_one("muls r5, r3, r4"),
                             in0=0xfffffff9, in1=6, exp0=(-42) & MASK32))
    sb.add_thunk("thk_88110_divu_d", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",   # 64-bit dividend in r4:r5
        "\tld\tr3, r2, 12",                     # 32-bit divisor in r3
        "\tdivu.d\tr6, r4, r3",                 # 64-bit quotient in r6:r7 (MC88110 10-16)
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    cases_88110.append(_case("thk_88110_divu_d", "int.88110.divu_d.0", "m88k.inst.88110_muldiv",
                             _encode_one("divu.d r6, r4, r3"),
                             in0=0x0000000100000010, in1=0x10, exp0=0x0000000010000001))
    cases_88110.append(_case("thk_88110_divu_d", "int.88110.divu_d.1", "m88k.inst.88110_muldiv",
                             _encode_one("divu.d r6, r4, r3"),
                             in0=0xffffffffffffffff, in1=2, exp0=0x7fffffffffffffff))
    # MC88110 supports signed div with negative operands in hardware (MC88110 §9.3.3)
    for idx, (a, b, q) in enumerate([(-100, 7, -14), (100, -7, -14), (-100, -7, 14)]):
        cases_88110.append(_case(t_div, f"int.88110.div_neg.{idx}", "m88k.inst.88110_muldiv",
                                 op_div, in0=a & MASK32, in1=b & MASK32, exp0=q & MASK32))
    sb.add_group("int.88110", CAP_M88K_BASE | CAP_M88K_88110, 0, 0, cases_88110)

    # 10. Trap tests (require CAP_M88K_TRAPS)
    trap_cases = []
    trap_cases.append(_case("thk_r_add", "trap.core.add_ovf.0", "m88k.inst.add_sub",
                            _encode_one("add r5, r3, r4"),
                            in0=0x7fffffff, in1=1, exp0=9, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_r_sub", "trap.core.sub_ovf.0", "m88k.inst.add_sub",
                            _encode_one("sub r5, r3, r4"),
                            in0=0x80000000, in1=1, exp0=9, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_imm_add", "trap.core.add_imm_ovf.0", "m88k.inst.add_sub",
                            _encode_one("add r5, r3, 0x1234"),
                            in0=0x7fffff00, in1=0x1234, exp0=9, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_imm_sub", "trap.core.sub_imm_ovf.0", "m88k.inst.add_sub",
                            _encode_one("sub r5, r3, 0x1234"),
                            in0=0x80000100, in1=0x1234, exp0=9, exp_trap=OG_TRAP_ARITH))
    sb.add_thunk("thk_trap_add_ci_ovf", [
        "\tld\tr3, r2, 4",            # 0xffffffff
        "\tld\tr4, r2, 12",           # 1
        "\tld\tr6, r2, 20",           # 0x7fffffff
        "\taddu.co\tr0, r3, r4",      # sets PSR.C = 1
        "\tadd.ci\tr5, r6, r0",       # 0x7fffffff + 0 + C(1) -> signed ovf (vec 9)
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_add_ci_ovf", "trap.core.add_ci_ovf.0", "m88k.inst.carry_ops",
                            _encode_one("add.ci r5, r6, r0"),
                            in0=0xffffffff, in1=1, in2=0x7fffffff, exp0=9, exp_trap=OG_TRAP_ARITH))
    sb.add_thunk("thk_trap_sub_ci_ovf", [
        "\tld\tr3, r2, 4",            # 0
        "\tld\tr4, r2, 12",           # 1
        "\tld\tr6, r2, 20",           # 0x80000000
        "\tsubu.co\tr0, r3, r4",      # 0 - 1 borrows -> PSR.C = 0
        "\tsub.ci\tr5, r6, r0",       # 0x80000000 - 0 - borrow(1) -> signed ovf (vec 9)
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_sub_ci_ovf", "trap.core.sub_ci_ovf.0", "m88k.inst.carry_ops",
                            _encode_one("sub.ci r5, r6, r0"),
                            in0=0, in1=1, in2=0x80000000, exp0=9, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_r_divu", "trap.core.divu_zero.0", "m88k.inst.divu",
                            _encode_one("divu r5, r3, r4"),
                            in0=42, in1=0, exp0=8, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_r_div", "trap.core.div_zero.0", "m88k.inst.div",
                            _encode_one("div r5, r3, r4"),
                            in0=42, in1=0, exp0=8, exp_trap=OG_TRAP_ARITH))

    sb.add_thunk("thk_trap_tbnd", [
        "\tld\tr3, r2, 4",
        "\ttbnd\tr3, 10",             # traps (vec 7) if unsigned r3 > 10
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_tbnd", "trap.core.tbnd.0", "m88k.inst.traps",
                            _encode_one("tbnd r3, 10"),
                            in0=11, exp0=7, exp_trap=OG_TRAP_ARITH))

    sb.add_thunk("thk_trap_tbnd_reg", [
        "\tld\tr3, r2, 4",
        "\tld\tr4, r2, 12",
        "\ttbnd\tr3, r4",             # traps (vec 7) if unsigned r3 > r4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_tbnd_reg", "trap.core.tbnd_reg.0", "m88k.inst.traps",
                            _encode_one("tbnd r3, r4"),
                            in0=11, in1=10, exp0=7, exp_trap=OG_TRAP_ARITH))

    sb.add_thunk("thk_trap_tb0", [
        "\tld\tr3, r2, 4",
        "\ttb0\t3, r3, 128",          # bit 3 of 0 is 0 -> vec 128
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_tb0", "trap.core.tb0.0", "m88k.inst.traps",
                            _encode_one("tb0 3, r3, 128"),
                            in0=0, exp0=128, exp_trap=OG_TRAP_OTHER))

    sb.add_thunk("thk_trap_tb1", [
        "\tld\tr3, r2, 4",
        "\ttb1\t3, r3, 129",          # bit 3 of 8 is 1 -> vec 129
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_tb1", "trap.core.tb1.0", "m88k.inst.traps",
                            _encode_one("tb1 3, r3, 129"),
                            in0=8, exp0=129, exp_trap=OG_TRAP_OTHER))

    sb.add_thunk("thk_trap_tcnd", [
        "\tld\tr3, r2, 4",
        "\ttcnd\teq0, r3, 130",       # r3 == 0 -> vec 130
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_tcnd", "trap.core.tcnd.0", "m88k.inst.traps",
                            _encode_one("tcnd eq0, r3, 130"),
                            in0=0, exp0=130, exp_trap=OG_TRAP_OTHER))

    sb.add_thunk("thk_trap_misalign", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r3, 1",            # unaligned 32-bit load -> vector 4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_misalign", "trap.core.misalign_ld.0", "m88k.inst.ld_st",
                            _encode_one("ld r4, r3, 1"),
                            exp0=4, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_misalign_h", [
        "\tld\tr3, r2, 44",
        "\tld.h\tr4, r3, 1",          # unaligned 16-bit load -> vector 4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_misalign_h", "trap.core.misalign_ldh.0", "m88k.inst.ld_st",
                            _encode_one("ld.h r4, r3, 1"),
                            exp0=4, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_misalign_st", [
        "\tld\tr3, r2, 44",
        "\tst\tr0, r3, 2",            # unaligned 32-bit store -> vector 4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_misalign_st", "trap.core.misalign_st.0", "m88k.inst.ld_st",
                            _encode_one("st r0, r3, 2"),
                            exp0=4, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_misalign_ldd", [
        "\tld\tr3, r2, 44",
        "\tld.d\tr4, r3, 4",          # word-aligned but not 8-byte aligned -> vector 4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_misalign_ldd", "trap.core.misalign_ldd.0", "m88k.inst.ld_st",
                            _encode_one("ld.d r4, r3, 4"),
                            exp0=4, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_sfd1_disabled", [
        "\tldcr\tr3, psr",
        "\tset\tr3, r3, 1<3>",        # PSR.SFD1 = 1 (disable SFU1/FPU)
        "\tstcr\tr3, psr",
        "\ttb1\t0, r0, 0",            # serialize
        "\tfadd.sss\tr5, r3, r4",     # must raise SFU1 precise (vec 114)
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_sfd1_disabled", "trap.core.sfd1_disabled.0", "m88k.behav.priv_sfd1_traps",
                            _encode_one("fadd.sss r5, r3, r4"),
                            exp0=114, exp_trap=OG_TRAP_ARITH))

    sb.add_thunk("thk_trap_unimp", [
        "\t.long\t0xfc000000",        # unimplemented opcode -> vector 5
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_unimp", "trap.core.unimp.0", "m88k.behav.unimp_opcode",
                            0xfc000000, exp0=5, exp_trap=OG_TRAP_ILLEGAL))
    sb.add_group("trap.core", CAP_M88K_BASE | CAP_M88K_FPU | CAP_M88K_TRAPS, 0, 0, trap_cases)

    # Cross-generation guard: the MC88100 doesn't decode bits 9 and 8 of MUL (MC88100 UM 2nd ed.,
    # page 3-73), so the MC88110-only MULU.D and MULS execute as MUL there: no trap, and MULU.D
    # only writes rD, not rD+1.
    sb.add_thunk("thk_88100_mulu_d", [
        "\tld\tr3, r2, 4", "\tld\tr4, r2, 12",
        "\tor\tr7, r0, 0x55",
        "\tmulu.d\tr6, r3, r4",
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    sb.add_group("guard.no_88110", CAP_M88K_BASE | CAP_M88K_FPU, CAP_M88K_88110, 0, [
        _case("thk_88100_mulu_d", "guard.no_88110.mulu_d", "m88k.behav.gen_guard",
              _encode_one("mulu.d r6, r3, r4"), in0=0x10000001, in1=0x10, exp0=0x0000001000000055),
        _case("thk_88110_muls", "guard.no_88110.muls", "m88k.behav.gen_guard",
              _encode_one("muls r5, r3, r4"), in0=0xfffffff9, in1=6, exp0=(-42) & MASK32),
    ])

    # 11. MC88110 FP extensions (fcvt.sd / fcvt.ds)
    sb.add_thunk("thk_88110_fcvt_sd", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\tfcvt.sd\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    sb.add_thunk("thk_88110_fcvt_ds", [
        "\tld\tr4, r2, 4",
        "\tfcvt.ds\tr6, r4",
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    sb.add_group("fp.88110", CAP_M88K_BASE | CAP_M88K_FPU | CAP_M88K_88110, 0, 0, [
        _case("thk_88110_fcvt_sd", "fp.88110.fcvt_sd.0", "m88k.inst.88110_xrf_fp",
              _encode_one("fcvt.sd r6, r4"), in0=f64_bits(1.5), exp0=f32_bits(1.5)),
        _case("thk_88110_fcvt_ds", "fp.88110.fcvt_ds.0", "m88k.inst.88110_xrf_fp",
              _encode_one("fcvt.ds r6, r4"), in0=f32_bits(-3.25), exp0=f64_bits(-3.25)),
    ])

    # 12. Architectural behaviors: delay-slot trap (SXIP/SNIP), SFRZ error (vec 10), SMC,
    #     and MC88100-only FP rD=r0 (vec 114) & negative div (vec 8)
    sb.add_thunk("thk_m88k_delay_trap", [
        "\tbr.n\t1f",
        "\ttb0\t0, r0, 128",           # traps in .n delay slot -> SNIP = 1f = SXIP + 12
        "\tnop",
        "\tnop",
        "1:\tjmp\tr1",
    ])
    sb.add_thunk("thk_m88k_sfrz_nontrap", [
        "\tldcr\tr3, psr",
        "\tset\tr3, r3, 1<0>",         # PSR.SFRZ = 1
        "\tstcr\tr3, psr",
        "\ttb1\t0, r0, 0",             # serialize
        "\tdivu\tr5, r3, r0",          # non-trap exception while SFRZ=1 -> vector 10 on 88100 & 88110!
        "\tjmp\tr1",
    ])
    sb.add_thunk("thk_m88k_sfrz_trap", [
        "\tldcr\tr3, psr",
        "\tset\tr3, r3, 1<0>",         # PSR.SFRZ = 1
        "\tstcr\tr3, psr",
        "\ttb1\t0, r0, 0",             # serialize
        "\ttb0\t0, r0, 128",           # trap while SFRZ=1 -> vec 128 on 88100, vec 10 on 88110!
        "\tjmp\tr1",
    ])
    sb.add_thunk("thk_m88k_smc", [
        "\tmov\tr10, r1",
        "\tld\tr3, r2, 44",            # scratch ptr
        "\tld32\tr4, 0x58a00055",      # or r5, r0, 0x0055
        "\tst\tr4, r3, 0",
        "\tld32\tr4, 0xf400c001",      # jmp r1
        "\tst\tr4, r3, 4",
        "\ttb1\t0, r0, 0",
        "\tjsr\tr3",                   # warm I-cache / dyntrans with 0x55
        "\tld\tr3, r2, 44",
        "\tld32\tr4, 0x58a01122",      # patch to or r5, r0, 0x1122
        "\tst\tr4, r3, 0",
        "\ttb1\t0, r0, 0",
        "\tjsr\tr3",                   # must return 0x1122
        "\tst\tr0, r2, 24",
        "\tst\tr5, r2, 28",
        "\tjmp\tr10",
    ])
    sb.add_thunk("thk_m88k_fp_r0", [
        "\tld\tr3, r2, 4", "\tld\tr4, r2, 12",
        "\tfadd.sss\tr0, r3, r4",      # MC88100 Table 3-4 Note: rD=r0 raises SFU1 vec 114
        "\tjmp\tr1",
    ])
    sb.add_group("behav.smc", CAP_M88K_BASE, 0, 0, [
        _case("thk_m88k_smc", "behav.smc.0", "m88k.behav.smc_invalidation",
              0x58a01122, exp0=0x1122),
    ])
    sb.add_group("behav.traps", CAP_M88K_BASE | CAP_M88K_TRAPS, 0, 0, [
        _case("thk_m88k_delay_trap", "behav.delay_slot_trap.0", "m88k.behav.delay_slot_trap",
              _encode_one("tb0 0, r0, 128"), exp0=0x1080, exp_trap=OG_TRAP_OTHER),
        _case("thk_m88k_sfrz_nontrap", "behav.sfrz_error.nontrap", "m88k.behav.sfrz_error_exception",
              _encode_one("divu r5, r3, r0"), exp0=10, exp_trap=OG_TRAP_OTHER),
    ])
    sb.add_group("behav.88100_traps", CAP_M88K_BASE | CAP_M88K_FPU | CAP_M88K_TRAPS, CAP_M88K_88110, 0, [
        _case("thk_m88k_fp_r0", "behav.88100.fp_r0_trap", "m88k.behav.fp_r0_dest_trap",
              _encode_one("fadd.sss r0, r3, r4"), in0=f32_bits(1.0), in1=f32_bits(2.0),
              exp0=114, exp_trap=OG_TRAP_ARITH),
        _case(t_div, "behav.88100.div_neg_trap", "m88k.behav.div_neg_88100",
              op_div, in0=(-10) & MASK32, in1=3, exp0=8, exp_trap=OG_TRAP_ARITH),
        _case("thk_m88k_sfrz_trap", "behav.sfrz_error.trap_88100", "m88k.behav.sfrz_error_exception",
              _encode_one("tb0 0, r0, 128"), exp0=128, exp_trap=OG_TRAP_OTHER),
    ])
    sb.add_group("behav.88110_traps", CAP_M88K_BASE | CAP_M88K_88110 | CAP_M88K_TRAPS, 0, 0, [
        _case("thk_m88k_sfrz_trap", "behav.sfrz_error.trap_88110", "m88k.behav.sfrz_error_exception",
              _encode_one("tb0 0, r0, 128"), exp0=10, exp_trap=OG_TRAP_OTHER),
    ])

    cov = load_coverage("m88k")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "m88k",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
