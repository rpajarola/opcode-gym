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
    RND_NORMAL,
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


def _m88k_fcmp_bits(a_u64: int, b_u64: int) -> int:
    va, _ = ieee_t_decode(a_u64)
    vb, _ = ieee_t_decode(b_u64)
    res = 1 << 0  # nc (not comparable = 0 -> cp = 1? Wait: bit 0=nc, bit 1=cp)
    # MC88100 UM §3.3 fcmp: bit 0 = nc, bit 1 = cp, bit 2 = eq, bit 3 = ne,
    # bit 4 = gt, bit 5 = le, bit 6 = lt, bit 7 = ge, bit 8 = ou (out of range),
    # bit 9 = ib (in bounds), bit 10 = in (in range), bit 11 = ob (out of bounds)
    # Check basic ordered bits (cp=bit1, eq=bit2, ne=bit3, gt=bit4, le=bit5, lt=bit6, ge=bit7)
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
    return res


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

    # Immediate forms: addu, subu, cmp
    for mnem, spec, imm, sem in [
        ("addu", "m88k.inst.addu_subu", 0x1234, lambda a: (a + 0x1234) & MASK32),
        ("subu", "m88k.inst.addu_subu", 0x1234, lambda a: (a - 0x1234) & MASK32),
        ("cmp",  "m88k.inst.cmp",       0x1234, lambda a: _m88k_cmp(a, 0x1234)),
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
        for idx, a in enumerate([0, 0x1234, 0x1233, 0x1235, 0x80000000, 0xffffffff]):
            alu_cases.append(_case(tname, f"int.alu.{mnem}_imm.{idx}", spec, op, in0=a, in1=imm, exp0=sem(a)))

    # 64-bit carry propagation via addu.co / addu.ci and subu.co / subu.ci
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
    for idx, (a, b) in enumerate([
        (0x00000001ffffffff, 0x0000000000000001),
        (0xffffffffffffffff, 0x0000000000000001),
        (0x123456789abcdef0, 0xfedcba9876543210),
    ]):
        alu_cases.append(_case("thk_carry_add64", f"int.alu.carry.add.{idx}", "m88k.inst.carry_ops",
                               _encode_one("addu.co r8, r4, r6"), in0=a, in1=b, exp0=(a + b) & MASK64))
        alu_cases.append(_case("thk_carry_sub64", f"int.alu.carry.sub.{idx}", "m88k.inst.carry_ops",
                               _encode_one("subu.co r8, r4, r6"), in0=a, in1=b, exp0=(a - b) & MASK64))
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

    # Immediate mask / or.u
    sb.add_thunk("thk_mask_imm", [
        "\tld\tr3, r2, 4", "\tmask\tr5, r3, 0x0ff0", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    sb.add_thunk("thk_or_u_imm", [
        "\tld\tr3, r2, 4", "\tor.u\tr5, r3, 0xabcd", "\tst\tr0, r2, 24", "\tst\tr5, r2, 28", "\tjmp\tr1",
    ])
    logic_cases.append(_case("thk_mask_imm", "int.logic.mask_imm.0", "m88k.inst.logic",
                             _encode_one("mask r5, r3, 0x0ff0"), in0=0x12345678, exp0=0x00000670))
    logic_cases.append(_case("thk_or_u_imm", "int.logic.or_u_imm.0", "m88k.inst.logic",
                             _encode_one("or.u r5, r3, 0xabcd"), in0=0x00001234, exp0=0xabcd1234))
    sb.add_group("int.logic", CAP_M88K_BASE, 0, 0, logic_cases)

    # 3. Multiply & Divide (non-trapping positive/unsigned)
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
    for idx, (a, b) in enumerate([
        (0, 1), (100, 7), (0xffffffff, 2), (0x80000000, 0x10000), (0xffffffff, 0xffffffff),
    ]):
        md_cases.append(_case(t_divu, f"int.muldiv.divu.{idx}", "m88k.inst.divu",
                              op_divu, in0=a, in1=b, exp0=(a // b) & MASK32))
    # Positive signed div (valid on both 88100 and 88110!)
    for idx, (a, b) in enumerate([(0, 1), (100, 7), (0x7fffffff, 3), (42, 42)]):
        md_cases.append(_case(t_div, f"int.muldiv.div.{idx}", "m88k.inst.div",
                              op_div, in0=a, in1=b, exp0=(a // b) & MASK32))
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

    # Delay slot (.n): verify delay-slot instruction executes when branch is taken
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

    sb.add_thunk("thk_fp_flt_ds", [
        "\tld\tr4, r2, 4",
        "\tflt.ds\tr6, r4",
        "\tst\tr6, r2, 24", "\tst\tr7, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_flt_ds", "fp.ieee.flt.0", "m88k.inst.fp_cmp_cvt",
                          _encode_one("flt.ds r6, r4"), in0=0xffffffd6, exp0=f64_bits(-42.0)))

    sb.add_thunk("thk_fp_trnc_sd", [
        "\tld\tr4, r2, 0", "\tld\tr5, r2, 4",
        "\ttrnc.sd\tr6, r4",
        "\tst\tr0, r2, 24", "\tst\tr6, r2, 28", "\tjmp\tr1",
    ])
    fp_cases.append(_case("thk_fp_trnc_sd", "fp.ieee.trnc.0", "m88k.inst.fp_cmp_cvt",
                          _encode_one("trnc.sd r6, r4"), in0=f64_bits(-3.9), exp0=(-3) & MASK32))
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
    sb.add_group("int.88110", CAP_M88K_BASE | CAP_M88K_88110, 0, 0, cases_88110)

    # 10. Trap tests (require CAP_M88K_TRAPS)
    trap_cases = []
    trap_cases.append(_case("thk_r_add", "trap.core.add_ovf.0", "m88k.inst.add_sub",
                            _encode_one("add r5, r3, r4"),
                            in0=0x7fffffff, in1=1, exp0=9, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_r_sub", "trap.core.sub_ovf.0", "m88k.inst.add_sub",
                            _encode_one("sub r5, r3, r4"),
                            in0=0x80000000, in1=1, exp0=9, exp_trap=OG_TRAP_ARITH))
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

    sb.add_thunk("thk_trap_misalign", [
        "\tld\tr3, r2, 44",
        "\tld\tr4, r3, 1",            # unaligned 32-bit load -> vector 4
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_misalign", "trap.core.misalign_ld.0", "m88k.inst.ld_st",
                            _encode_one("ld r4, r3, 1"),
                            exp0=4, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_unimp", [
        "\t.long\t0xfc000000",        # unimplemented opcode -> vector 5
        "\tjmp\tr1",
    ])
    trap_cases.append(_case("thk_trap_unimp", "trap.core.unimp.0", "m88k.behav.unimp_opcode",
                            0xfc000000, exp0=5, exp_trap=OG_TRAP_ILLEGAL))
    sb.add_group("trap.core", CAP_M88K_BASE | CAP_M88K_FPU | CAP_M88K_TRAPS, 0, 0, trap_cases)

    cov = load_coverage("m88k")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "m88k",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
