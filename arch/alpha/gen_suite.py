"""
Alpha AXP test suite generator for opcode-gym (MIT License).

Emits Alpha assembly defining:
  - alpha_detect_common(struct og_cpu_info *info)
  - Per-instruction evaluation thunks (compact, table-driven)
  - Compact struct og_case / og_group / og_suite tables with exact expected
    values computed by Python integer semantics and gen/fpmodel.py
  - Manifest of registered test IDs & coverage.yaml spec references
"""

from __future__ import annotations

import os
import random
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from gen.corpus import (
    MASK64,
    SHIFT_EDGE,
    f32_as_f64_bits,
    f64_bits,
    fp_normal_values,
    int64_values,
    sext,
)
from gen.fpmodel import (
    FpTrap,
    RND_CHOPPED,
    RND_MINUS,
    RND_NORMAL,
    RND_PLUS,
    RND_VAX,
    alpha_cvtgq,
    alpha_cvtlq,
    alpha_cvtq_ieee,
    alpha_cvtql,
    alpha_cvttq,
    alpha_cvtts,
    alpha_ldf_reg,
    alpha_ldg_reg,
    alpha_lds_reg,
    alpha_stf_mem,
    alpha_stg_mem,
    alpha_sts_mem,
    ieee_arith_alpha,
    ieee_t_decode,
    vax_d_decode,
    vax_f_decode,
    vax_g_decode,
    vax_pack,
)
from tools.asm.alpha import AlphaAssembler
from tools.coverage import compute_counts, load_coverage

# Capability bits (shared with rt/alpha/*.S)
CAP_ALPHA_BASE = 1 << 0
CAP_ALPHA_FPU = 1 << 1
CAP_ALPHA_INF_RND = 1 << 2
CAP_ALPHA_BWX = 1 << 3
CAP_ALPHA_FIX = 1 << 4
CAP_ALPHA_CIX = 1 << 5
CAP_ALPHA_MVI = 1 << 6
CAP_ALPHA_TRAPS = 1 << 7

# Quirk bits
QUIRK_EV4_UNDERFLOW_TRUE_ZERO = 1 << 0

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_UNALIGN = 3
OG_TRAP_FEN = 4


# ---------------------------------------------------------------------------
# Exact Python reference semantics for Alpha integer instructions

def _s32(x: int) -> int:
    return sext(x, 32) & MASK64


def _cmpbge(a: int, b: int) -> int:
    res = 0
    for i in range(8):
        if ((a >> (i * 8)) & 0xff) >= ((b >> (i * 8)) & 0xff):
            res |= 1 << i
    return res


def _zap(a: int, m: int, invert: bool = False) -> int:
    res = 0
    for i in range(8):
        bit = (m >> i) & 1
        keep = bool(bit) if invert else not bool(bit)
        if keep:
            res |= a & (0xff << (i * 8))
    return res


def _byte_mask(width: int, pos: int, high: bool) -> int:
    p = pos & 7
    base = (1 << width) - 1
    if high:
        if p == 0:
            return 0
        m = (base << p) >> 8
    else:
        m = base << p
    return m & 0xff


def _ext(a: int, pos: int, width: int, high: bool) -> int:
    p = pos & 7
    shift = ((64 - p * 8) & 63) if high else (p * 8)
    v = ((a << shift) & MASK64) if high else (a >> shift)
    mask = (1 << (width * 8)) - 1
    return v & mask


def _ins(a: int, pos: int, width: int, high: bool) -> int:
    p = pos & 7
    mask = (1 << (width * 8)) - 1
    v = a & mask
    if high:
        return 0 if p == 0 else (v >> (64 - p * 8))
    return (v << (p * 8)) & MASK64


def _msk(a: int, pos: int, width: int, high: bool) -> int:
    return _zap(a, _byte_mask(width, pos, high), invert=False)


def _ovf_addl(a: int, b: int) -> bool:
    return sext(a, 32) + sext(b, 32) != sext(a + b, 32)


def _ovf_subl(a: int, b: int) -> bool:
    return sext(a, 32) - sext(b, 32) != sext(a - b, 32)


def _ovf_addq(a: int, b: int) -> bool:
    return sext(a, 64) + sext(b, 64) != sext(a + b, 64)


def _ovf_subq(a: int, b: int) -> bool:
    return sext(a, 64) - sext(b, 64) != sext(a - b, 64)


def _ovf_mull(a: int, b: int) -> bool:
    return sext(a, 32) * sext(b, 32) != sext(a * b, 32)


def _ovf_mulq(a: int, b: int) -> bool:
    return sext(a, 64) * sext(b, 64) != sext(a * b, 64)


INT_SEMANTICS = {
    "addl": (lambda a, b: _s32(a + b), None),
    "addl/v": (lambda a, b: _s32(a + b), _ovf_addl),
    "s4addl": (lambda a, b: _s32((a << 2) + b), None),
    "s8addl": (lambda a, b: _s32((a << 3) + b), None),
    "subl": (lambda a, b: _s32(a - b), None),
    "subl/v": (lambda a, b: _s32(a - b), _ovf_subl),
    "s4subl": (lambda a, b: _s32((a << 2) - b), None),
    "s8subl": (lambda a, b: _s32((a << 3) - b), None),
    "addq": (lambda a, b: (a + b) & MASK64, None),
    "addq/v": (lambda a, b: (a + b) & MASK64, _ovf_addq),
    "s4addq": (lambda a, b: ((a << 2) + b) & MASK64, None),
    "s8addq": (lambda a, b: ((a << 3) + b) & MASK64, None),
    "subq": (lambda a, b: (a - b) & MASK64, None),
    "subq/v": (lambda a, b: (a - b) & MASK64, _ovf_subq),
    "s4subq": (lambda a, b: ((a << 2) - b) & MASK64, None),
    "s8subq": (lambda a, b: ((a << 3) - b) & MASK64, None),
    "cmpeq": (lambda a, b: 1 if a == b else 0, None),
    "cmplt": (lambda a, b: 1 if sext(a, 64) < sext(b, 64) else 0, None),
    "cmple": (lambda a, b: 1 if sext(a, 64) <= sext(b, 64) else 0, None),
    "cmpult": (lambda a, b: 1 if a < b else 0, None),
    "cmpule": (lambda a, b: 1 if a <= b else 0, None),
    "cmpbge": (_cmpbge, None),
    "mull": (lambda a, b: _s32(sext(a, 32) * sext(b, 32)), None),
    "mull/v": (lambda a, b: _s32(sext(a, 32) * sext(b, 32)), _ovf_mull),
    "mulq": (lambda a, b: (a * b) & MASK64, None),
    "mulq/v": (lambda a, b: (a * b) & MASK64, _ovf_mulq),
    "umulh": (lambda a, b: ((a * b) >> 64) & MASK64, None),
    "and": (lambda a, b: a & b, None),
    "bic": (lambda a, b: a & (~b & MASK64), None),
    "bis": (lambda a, b: a | b, None),
    "ornot": (lambda a, b: a | (~b & MASK64), None),
    "xor": (lambda a, b: a ^ b, None),
    "eqv": (lambda a, b: (a ^ (~b & MASK64)) & MASK64, None),
    "sll": (lambda a, b: (a << (b & 63)) & MASK64, None),
    "srl": (lambda a, b: (a & MASK64) >> (b & 63), None),
    "sra": (lambda a, b: (sext(a, 64) >> (b & 63)) & MASK64, None),
    "zap": (lambda a, b: _zap(a, b, False), None),
    "zapnot": (lambda a, b: _zap(a, b, True), None),
    "mskbl": (lambda a, b: _msk(a, b, 1, False), None),
    "mskwl": (lambda a, b: _msk(a, b, 2, False), None),
    "mskll": (lambda a, b: _msk(a, b, 4, False), None),
    "mskql": (lambda a, b: _msk(a, b, 8, False), None),
    "mskwh": (lambda a, b: _msk(a, b, 2, True), None),
    "msklh": (lambda a, b: _msk(a, b, 4, True), None),
    "mskqh": (lambda a, b: _msk(a, b, 8, True), None),
    "extbl": (lambda a, b: _ext(a, b, 1, False), None),
    "extwl": (lambda a, b: _ext(a, b, 2, False), None),
    "extll": (lambda a, b: _ext(a, b, 4, False), None),
    "extql": (lambda a, b: _ext(a, b, 8, False), None),
    "extwh": (lambda a, b: _ext(a, b, 2, True), None),
    "extlh": (lambda a, b: _ext(a, b, 4, True), None),
    "extqh": (lambda a, b: _ext(a, b, 8, True), None),
    "insbl": (lambda a, b: _ins(a, b, 1, False), None),
    "inswl": (lambda a, b: _ins(a, b, 2, False), None),
    "insll": (lambda a, b: _ins(a, b, 4, False), None),
    "insql": (lambda a, b: _ins(a, b, 8, False), None),
    "inswh": (lambda a, b: _ins(a, b, 2, True), None),
    "inslh": (lambda a, b: _ins(a, b, 4, True), None),
    "insqh": (lambda a, b: _ins(a, b, 8, True), None),
}

CMOV_COND = {
    "cmoveq": lambda a: a == 0,
    "cmovne": lambda a: a != 0,
    "cmovlt": lambda a: sext(a, 64) < 0,
    "cmovge": lambda a: sext(a, 64) >= 0,
    "cmovle": lambda a: sext(a, 64) <= 0,
    "cmovgt": lambda a: sext(a, 64) > 0,
    "cmovlbs": lambda a: (a & 1) == 1,
    "cmovlbc": lambda a: (a & 1) == 0,
}

SPEC_FOR_INT = {
    "addl": "alpha.inst.addl", "addl/v": "alpha.inst.addl_v",
    "s4addl": "alpha.inst.s4addl", "s8addl": "alpha.inst.s8addl",
    "subl": "alpha.inst.subl", "subl/v": "alpha.inst.subl_v",
    "s4subl": "alpha.inst.s4subl", "s8subl": "alpha.inst.s8subl",
    "addq": "alpha.inst.addq", "addq/v": "alpha.inst.addq_v",
    "s4addq": "alpha.inst.s4addq", "s8addq": "alpha.inst.s8addq",
    "subq": "alpha.inst.subq", "subq/v": "alpha.inst.subq_v",
    "s4subq": "alpha.inst.s4subq", "s8subq": "alpha.inst.s8subq",
    "cmpeq": "alpha.inst.cmp", "cmplt": "alpha.inst.cmp", "cmple": "alpha.inst.cmp",
    "cmpult": "alpha.inst.cmp", "cmpule": "alpha.inst.cmp", "cmpbge": "alpha.inst.cmp",
    "mull": "alpha.inst.mull", "mull/v": "alpha.inst.mull_v",
    "mulq": "alpha.inst.mulq", "mulq/v": "alpha.inst.mulq_v",
    "umulh": "alpha.inst.umulh",
    "and": "alpha.inst.logic", "bic": "alpha.inst.logic", "bis": "alpha.inst.logic",
    "ornot": "alpha.inst.logic", "xor": "alpha.inst.logic", "eqv": "alpha.inst.logic",
    "sll": "alpha.inst.shift", "srl": "alpha.inst.shift", "sra": "alpha.inst.shift",
    "zap": "alpha.inst.byte_zap", "zapnot": "alpha.inst.byte_zap",
}


def _spec_for_int(mnem: str) -> str:
    if mnem in SPEC_FOR_INT:
        return SPEC_FOR_INT[mnem]
    if mnem.startswith("cmov"):
        return "alpha.inst.cmov"
    return "alpha.inst.byte_ext_ins_msk"


def _encode_one(insn: str) -> int:
    a = AlphaAssembler()
    a.add_source(".text\n\t" + insn + "\n")
    img = a.assemble()
    return struct.unpack_from("<I", img.data, 0)[0]


# ---------------------------------------------------------------------------
# Suite builder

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

    def add_thunk(self, name: str, body_lines: list[str]) -> str:
        if name not in self.thunks:
            self.thunks[name] = body_lines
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
        lines: list[str] = [
            "/* Generated by arch/alpha/gen_suite.py (MIT License). */",
            "",
            ".text",
            _ALPHA_DETECT_COMMON_ASM,
            "",
        ]
        # Thunks
        for name, body in self.thunks.items():
            lines.append(".align 2")
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        # Strings in .rodata
        lines.append(".rodata")
        lines.append(".align 3")
        arch_lbl = self.intern("alpha")
        for s, lbl in self.strings.items():
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f"{lbl}:")
            lines.append(f'\t.asciz "{esc}"')
        lines.append("")

        # Case tables
        for gi, g in enumerate(self.groups):
            lines.append(".align 3")
            lines.append(f"og_cases_{gi}:")
            for c in g["cases"]:
                lines.append(
                    f"\t.quad 0x{c['in0'] & MASK64:016x}, 0x{c['in1'] & MASK64:016x}, "
                    f"0x{c['in2'] & MASK64:016x}, 0x{c['exp0'] & MASK64:016x}"
                )
                lines.append(
                    f"\t.quad {c['exp_trap']}, 0x{c['quirk_mask'] & MASK64:016x}, "
                    f"0x{c['quirk_exp0'] & MASK64:016x}, 0x{c['opcode'] & 0xffffffff:08x}"
                )
                lines.append(
                    f"\t.quad {c['fn']}, {self.strings[c['id']]}, {self.strings[c['spec']]}"
                )
            lines.append("")

        # Group table
        lines.append(".align 3")
        lines.append("og_groups:")
        for gi, g in enumerate(self.groups):
            lines.append(
                f"\t.quad 0x{g['req_caps']:x}, 0x{g['excl_caps']:x}, "
                f"{len(g['cases'])}, 0x{g['flags']:x}"
            )
            lines.append(f"\t.quad {self.strings[g['name']]}, og_cases_{gi}")
        lines.append("")

        # Suite root struct
        lines.append(".align 3")
        lines.append(".globl og_alpha_suite")
        lines.append("og_alpha_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.quad {arch_lbl}, og_groups")
        lines.append("")
        return "\n".join(lines) + "\n"


_ALPHA_DETECT_COMMON_ASM = """
/*
 * alpha_detect_common(a0 = struct og_cpu_info *info)
 * Uses unprivileged implver and amask (valid on EV4, EV5, EV6).
 */
.align 2
.globl alpha_detect_common
alpha_detect_common:
	lda	$30, -16($30)
	stq	$29, 0($30)
	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)

	implver	$1			/* $1 = 0 (EV4), 1 (EV5), 2 (EV6) */
	ldiq	$2, 0x1ff
	amask	$2, $3			/* $3 = unsupported feature mask */

	stq	$1, 16($16)		/* raw_id0 = implver */
	stq	$3, 24($16)		/* raw_id1 = amask(0x1ff) */
	stq	$31, 40($16)		/* mask_rev = 0 */
	lda	$4, 64($31)
	stq	$4, 48($16)		/* word_bits = 64 */
	stq	$31, 56($16)		/* endian_be = 0 (LE) */

	/* Base caps = CAP_ALPHA_BASE | CAP_ALPHA_FPU (0x3) */
	lda	$4, 3($31)
	/* If implver >= 1: hardware +-inf rounding (CAP_ALPHA_INF_RND = 0x4) */
	beq	$1, 2f
	bis	$4, 4, $4
2:
	/* BWX: !(amask & 1) -> 0x8 */
	and	$3, 1, $5
	bne	$5, 3f
	bis	$4, 8, $4
3:
	/* FIX: !(amask & 2) -> 0x10 */
	and	$3, 2, $5
	bne	$5, 4f
	bis	$4, 16, $4
4:
	/* CIX: !(amask & 4) -> 0x20 */
	and	$3, 4, $5
	bne	$5, 5f
	bis	$4, 32, $4
5:
	/* MVI: !(amask & 0x100) -> 0x40 */
	srl	$3, 8, $5
	and	$5, 1, $5
	bne	$5, 6f
	bis	$4, 64, $4
6:
	stq	$4, 0($16)		/* caps */

	/* Quirks: EV4 (implver == 0) gets QUIRK_EV4_UNDERFLOW_TRUE_ZERO (1) */
	cmpeq	$1, 0, $5
	stq	$5, 8($16)		/* quirks */

	/* Arch name */
	ldaddr	$4, str_arch_alpha
	stq	$4, 64($16)

	/* CPU name string from implver */
	ldaddr	$4, str_cpu_ev4
	beq	$1, 7f
	ldaddr	$4, str_cpu_ev5
	cmpeq	$1, 1, $5
	bne	$5, 7f
	ldaddr	$4, str_cpu_ev6
	cmpeq	$1, 2, $5
	bne	$5, 7f
	ldaddr	$4, str_cpu_other
7:
	stq	$4, 72($16)		/* cpu_name (+64 + 8 = +72) */
	ldq	$29, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_arch_alpha:
	.asciz "alpha"
str_cpu_ev4:
	.asciz "21064-ev4"
str_cpu_ev5:
	.asciz "21164-ev5"
str_cpu_ev6:
	.asciz "21264-ev6"
str_cpu_other:
	.asciz "alpha-other"
.text
"""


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


def _san(name: str) -> str:
    return name.replace("/", "_").replace(".", "_")


def build_alpha_suite(seed: int = 0xA1FA2026) -> tuple[str, dict]:
    rng = random.Random(seed)
    sb = SuiteBuilder()
    vals = int64_values(rng, extra=16)

    def add_int_bin_group(group_name: str, mnems: list[str], pairs_per_op: int = 20) -> None:
        cases = []
        for mnem in mnems:
            sem, ovf = INT_SEMANTICS[mnem]
            tname = f"thk_int_{_san(mnem)}"
            ins = f"{mnem} $1, $2, $3"
            opcode = _encode_one(ins)
            sb.add_thunk(tname, [
                "\tldq\t$1, 0($16)",
                "\tldq\t$2, 8($16)",
                f"\t{ins}",
                "\tstq\t$3, 24($16)",
                "\tret\t$31, ($26), 1",
            ])
            spec = _spec_for_int(mnem)
            base_id = f"{group_name}.{_san(mnem)}"
            # Deterministic curated pairs + PRNG pairs
            test_pairs = [
                (0, 0), (0, 1), (1, 0), (1, 1),
                (0x7fffffff, 1), (0x80000000, 1), (0xffffffff, 1),
                (0x7fffffffffffffff, 1), (0x8000000000000000, 1),
                (MASK64, 1), (MASK64, MASK64),
                (0x0123456789abcdef, 0xfedcba9876543210),
            ]
            if mnem in ("sll", "srl", "sra", "zap", "zapnot") or mnem[:3] in ("msk", "ext", "ins"):
                for sh in SHIFT_EDGE[:10]:
                    test_pairs.append((0x8123456789abcdef, sh))
            while len(test_pairs) < pairs_per_op:
                test_pairs.append((rng.choice(vals), rng.choice(vals)))
            n_added = 0
            for a, b in test_pairs:
                if ovf and ovf(a, b):
                    continue
                exp = sem(a, b)
                cases.append(_case(tname, f"{base_id}.{n_added}", spec, opcode, in0=a, in1=b, exp0=exp))
                n_added += 1
        sb.add_group(group_name, CAP_ALPHA_BASE, 0, 0, cases)

    # 1. Integer arithmetic, multiply, logic, shift/byte
    add_int_bin_group("int.arith", [
        "addl", "addl/v", "s4addl", "s8addl", "subl", "subl/v", "s4subl", "s8subl",
        "addq", "addq/v", "s4addq", "s8addq", "subq", "subq/v", "s4subq", "s8subq",
        "cmpeq", "cmplt", "cmple", "cmpult", "cmpule", "cmpbge",
    ], pairs_per_op=16)

    add_int_bin_group("int.mul", ["mull", "mull/v", "mulq", "mulq/v", "umulh"], pairs_per_op=20)
    add_int_bin_group("int.logic", ["and", "bic", "bis", "ornot", "xor", "eqv"], pairs_per_op=16)
    add_int_bin_group("int.shift", [
        "sll", "srl", "sra", "zap", "zapnot",
        "mskbl", "mskwl", "mskll", "mskql", "mskwh", "msklh", "mskqh",
        "extbl", "extwl", "extll", "extql", "extwh", "extlh", "extqh",
        "insbl", "inswl", "insll", "insql", "inswh", "inslh", "insqh",
    ], pairs_per_op=16)

    # 2. Conditional moves
    cmov_cases = []
    cmov_sentinel = 0x5555aaaa5555aaaa
    for mnem, pred in CMOV_COND.items():
        tname = f"thk_cmov_{mnem}"
        ins = f"{mnem} $1, $2, $3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldq\t$1, 0($16)",
            "\tldq\t$2, 8($16)",
            "\tldq\t$3, 16($16)",
            f"\t{ins}",
            "\tstq\t$3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, a in enumerate([0, 1, 2, MASK64, 0x8000000000000000, 0x7fffffffffffffff, 0x100000000]):
            b = 0x1122334455667788
            exp = b if pred(a) else cmov_sentinel
            cmov_cases.append(_case(
                tname, f"int.cmov.{mnem}.{idx}", "alpha.inst.cmov", opcode,
                in0=a, in1=b, in2=cmov_sentinel, exp0=exp,
            ))
    sb.add_group("int.cmov", CAP_ALPHA_BASE, 0, 0, cmov_cases)

    # 2b. Operate literal form (SRM v6 §3.3.3: bit 12 = 1, 8-bit unsigned literal 0..255)
    lit_cases = []
    lit_specs = [
        ("addq",    255,  lambda a, b: (a + b) & MASK64),
        ("subl",    100,  lambda a, b: _s32(a - b)),
        ("s4addq",  7,    lambda a, b: ((a << 2) + b) & MASK64),
        ("cmplt",   10,   lambda a, b: 1 if sext(a, 64) < b else 0),
        ("cmpule",  200,  lambda a, b: 1 if a <= b else 0),
        ("and",     0x55, lambda a, b: a & b),
        ("bic",     0x0f, lambda a, b: a & (~b & MASK64)),
        ("xor",     0xff, lambda a, b: a ^ b),
        ("sll",     13,   lambda a, b: (a << (b & 63)) & MASK64),
        ("sra",     7,    lambda a, b: (sext(a, 64) >> (b & 63)) & MASK64),
        ("zapnot",  15,   lambda a, b: _zap(a, b, True)),
        ("extbl",   3,    lambda a, b: _ext(a, b, 1, False)),
        ("mull",    13,   lambda a, b: _s32(sext(a, 32) * b)),
        ("umulh",   17,   lambda a, b: ((a * b) >> 64) & MASK64),
    ]
    for mnem, lit, sem in lit_specs:
        tname = f"thk_lit_{mnem}"
        ins = f"{mnem} $1, {lit}, $3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldq\t$1, 0($16)",
            f"\t{ins}",
            "\tstq\t$3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, a in enumerate([0, 9, 10, 200, 0x8123456789abcdef, MASK64]):
            lit_cases.append(_case(tname, f"int.lit.{mnem}.{idx}", "alpha.inst.operate_lit",
                                   opcode, in0=a, in1=lit, exp0=sem(a, lit)))
    sb.add_thunk("thk_lit_cmovne", [
        "\tldq\t$1, 0($16)",
        "\tldq\t$3, 16($16)",
        "\tcmovne\t$1, 42, $3",
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    for idx, (a, exp) in enumerate([(0, cmov_sentinel), (1, 42), (MASK64, 42)]):
        lit_cases.append(_case("thk_lit_cmovne", f"int.lit.cmovne.{idx}", "alpha.inst.operate_lit",
                               _encode_one("cmovne $1, 42, $3"),
                               in0=a, in1=42, in2=cmov_sentinel, exp0=exp))
    sb.add_group("int.lit", CAP_ALPHA_BASE, 0, 0, lit_cases)

    # 3. Memory loads/stores & LL/SC (uses ctx->scratch at +40)
    mem_cases = []
    sb.add_thunk("thk_lda", [
        "\tldq\t$1, 0($16)",
        "\tlda\t$2, -12345($1)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_ldah", [
        "\tldq\t$1, 0($16)",
        "\tldah\t$2, -2($1)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_lda", "mem.loadstore.lda.0", "alpha.inst.lda_ldah",
                           _encode_one("lda $2, -12345($1)"), in0=0x100000, exp0=(0x100000 - 12345) & MASK64))
    mem_cases.append(_case("thk_ldah", "mem.loadstore.ldah.0", "alpha.inst.lda_ldah",
                           _encode_one("ldah $2, -2($1)"), in0=0x100000, exp0=(0x100000 - 0x20000) & MASK64))

    # stq + ldl (sign-extending 32-bit load) + ldq + ldq_u + stq_u + stl
    sb.add_thunk("thk_mem_ldl", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 0($1)",
        "\tldl\t$3, 4($1)",
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_ldl", "mem.loadstore.ldl.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("ldl $3, 4($1)"), in0=0x8000000112345678, exp0=0xffffffff80000001))

    sb.add_thunk("thk_mem_ldq_stq", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 16($1)",
        "\tldq\t$3, 16($1)",
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_ldq_stq", "mem.loadstore.ldq.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("ldq $3, 16($1)"), in0=0xdeadbeefcafebabe, exp0=0xdeadbeefcafebabe))
    mem_cases.append(_case("thk_mem_ldq_stq", "mem.loadstore.stq.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("stq $2, 16($1)"), in0=0x0123456789abcdef, exp0=0x0123456789abcdef))

    sb.add_thunk("thk_mem_stl", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tldq\t$3, 8($16)",
        "\tstq\t$2, 32($1)",
        "\tstl\t$3, 36($1)",
        "\tldq\t$4, 32($1)",
        "\tstq\t$4, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_stl", "mem.loadstore.stl.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("stl $3, 36($1)"), in0=0x1111111122222222, in1=0xaaaaaaaa, exp0=0xaaaaaaaa22222222))

    sb.add_thunk("thk_mem_unalign_u", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq_u\t$2, 51($1)",  # 51 & ~7 == 48
        "\tldq_u\t$3, 53($1)",  # 53 & ~7 == 48
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_unalign_u", "mem.loadstore.ldq_u.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("ldq_u $3, 53($1)"), in0=0xfedcba9876543210, exp0=0xfedcba9876543210))
    mem_cases.append(_case("thk_mem_unalign_u", "mem.loadstore.stq_u.0", "alpha.inst.ldl_ldq_stl_stq",
                           _encode_one("stq_u $2, 51($1)"), in0=0x1122334455667788, exp0=0x1122334455667788))

    sb.add_thunk("thk_mem_llsc", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 64($1)",
        "\tldq_l\t$3, 64($1)",
        "\taddq\t$3, 5, $3",
        "\tstq_c\t$3, 64($1)",
        "\tldq\t$4, 64($1)",
        "\taddq\t$4, $3, $4",   # value + success(1)
        "\tstq\t$4, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_llsc", "mem.loadstore.llsc.0", "alpha.inst.ll_sc",
                           _encode_one("stq_c $3, 64($1)"), in0=100, exp0=106))

    # 32-bit ldl_l / stl_c (verifies sign-extension on ldl_l and 32-bit store on stl_c)
    sb.add_thunk("thk_mem_llsc_l", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 72($1)",
        "\tldl_l\t$3, 72($1)",
        "\taddl\t$3, 5, $4",
        "\tstl_c\t$4, 72($1)",
        "\tldl\t$5, 72($1)",
        "\taddq\t$5, $4, $5",   # sign-extended new value + success(1)
        "\tstq\t$5, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_llsc_l", "mem.loadstore.llsc_l.0", "alpha.inst.ll_sc",
                           _encode_one("stl_c $4, 72($1)"),
                           in0=0x00000000fffffffe, exp0=(sext(0xfffffffe + 5, 32) + 1) & MASK64))

    # LL/SC failure: stq_c without prior ldq_l must return 0 and not modify memory;
    # second stq_c after a succeeding stq_c must also fail (lock cleared).
    sb.add_thunk("thk_mem_llsc_fail_nolock", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 88($1)",
        "\tldq\t$3, 8($16)",
        "\tstq_c\t$3, 88($1)",  # no prior ldq_l -> $3 must be 0, mem unchanged
        "\tldq\t$4, 88($1)",
        "\tsll\t$3, 63, $3",
        "\tbis\t$4, $3, $4",
        "\tstq\t$4, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_llsc_fail_nolock", "mem.loadstore.llsc_fail.0", "alpha.inst.ll_sc",
                           _encode_one("stq_c $3, 88($1)"),
                           in0=0x0011223344556677, in1=0x00aabbccddeeff00, exp0=0x0011223344556677))

    sb.add_thunk("thk_mem_llsc_fail_double", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstq\t$2, 96($1)",
        "\tldq_l\t$3, 96($1)",
        "\taddq\t$3, 1, $3",
        "\tstq_c\t$3, 96($1)",  # succeeds -> $3 = 1, mem = in0 + 1
        "\taddq\t$2, 99, $4",
        "\tstq_c\t$4, 96($1)",  # lock cleared -> $4 = 0, mem stays in0 + 1
        "\tldq\t$5, 96($1)",
        "\tsll\t$4, 62, $4",
        "\tsll\t$3, 60, $3",
        "\tbis\t$5, $3, $5",
        "\tbis\t$5, $4, $5",
        "\tstq\t$5, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    mem_cases.append(_case("thk_mem_llsc_fail_double", "mem.loadstore.llsc_fail.1", "alpha.inst.ll_sc",
                           _encode_one("stq_c $4, 96($1)"),
                           in0=0x100, exp0=(1 << 60) | 0x101))
    sb.add_group("mem.loadstore", CAP_ALPHA_BASE, 0, 0, mem_cases)

    # 4. Branches, JSR/RET, RC/RS, barriers
    flow_cases = []
    br_preds = {
        "beq": lambda a: a == 0,
        "bne": lambda a: a != 0,
        "blt": lambda a: sext(a, 64) < 0,
        "bge": lambda a: sext(a, 64) >= 0,
        "ble": lambda a: sext(a, 64) <= 0,
        "bgt": lambda a: sext(a, 64) > 0,
        "blbs": lambda a: (a & 1) == 1,
        "blbc": lambda a: (a & 1) == 0,
    }
    for mnem, pred in br_preds.items():
        tname = f"thk_br_{mnem}"
        sb.add_thunk(tname, [
            "\tldq\t$1, 0($16)",
            "\tlda\t$2, 1($31)",
            f"\t{mnem}\t$1, 1f",
            "\tlda\t$2, 0($31)",
            "1:\tstq\t$2, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        op = _encode_one(f"{mnem} $1, .")
        for idx, a in enumerate([0, 1, 2, MASK64, 0x8000000000000000, 0x7fffffffffffffff]):
            flow_cases.append(_case(tname, f"flow.branch.int.{mnem}.{idx}", "alpha.inst.branches",
                                    op, in0=a, exp0=1 if pred(a) else 0))

    sb.add_thunk("thk_jsr", [
        "\tlda\t$30, -16($30)",
        "\tstq\t$26, 0($30)",
        "\tbr\t$1, 1f",
        "1:\tlda\t$2, (2f - 1b)($1)",
        "\tjsr\t$3, ($2), 0",
        "3:\tbr\t$31, 4f",
        "2:\tlda\t$4, (3b - 1b)($1)",
        "\tsubq\t$3, $4, $5",
        "\tstq\t$5, 24($16)",
        "\tret\t$31, ($3), 1",
        "4:\tldq\t$26, 0($30)",
        "\tlda\t$30, 16($30)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_jsr", "flow.branch.jsr.0", "alpha.inst.branches",
                            _encode_one("jsr $3, ($2), 0"), exp0=0))

    # BSR, JMP (with Rbv | 3 low-2-bit masking per SRM v6 §4.3.3), and JSR_COROUTINE
    sb.add_thunk("thk_bsr", [
        "\tlda\t$30, -16($30)",
        "\tstq\t$26, 0($30)",
        "\tbr\t$1, 1f",
        "1:\tbsr\t$3, 2f",
        "3:\tbr\t$31, 4f",
        "2:\tlda\t$4, (3b - 1b)($1)",
        "\tsubq\t$3, $4, $5",
        "\tstq\t$5, 24($16)",
        "\tret\t$31, ($3), 1",
        "4:\tldq\t$26, 0($30)",
        "\tlda\t$30, 16($30)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_bsr", "flow.branch.bsr.0", "alpha.inst.branches",
                            _encode_one("bsr $3, ."), exp0=0))

    sb.add_thunk("thk_jmp_mask", [
        "\tbr\t$1, 1f",
        "1:\tlda\t$2, (2f - 1b)($1)",
        "\tbis\t$2, 3, $2",     # set low 2 bits — jmp MUST clear them (Rbv & ~3)
        "\tjmp\t$3, ($2), 0",
        "3:\tbr\t$31, 4f",
        "2:\tlda\t$4, (3b - 1b)($1)",
        "\tsubq\t$3, $4, $5",
        "\tstq\t$5, 24($16)",
        "4:\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_jmp_mask", "flow.branch.jmp_mask.0", "alpha.inst.branches",
                            _encode_one("jmp $3, ($2), 0"), exp0=0))

    sb.add_thunk("thk_jsr_coro", [
        "\tlda\t$30, -16($30)",
        "\tstq\t$26, 0($30)",
        "\tbr\t$1, 1f",
        "1:\tlda\t$2, (2f - 1b)($1)",
        "\tjsr_coroutine\t$3, ($2), 0",
        "3:\tbr\t$31, 4f",
        "2:\tlda\t$4, (3b - 1b)($1)",
        "\tsubq\t$3, $4, $5",
        "\tstq\t$5, 24($16)",
        "\tjsr_coroutine\t$31, ($3), 0",
        "4:\tldq\t$26, 0($30)",
        "\tlda\t$30, 16($30)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_jsr_coro", "flow.branch.jsr_coro.0", "alpha.inst.branches",
                            _encode_one("jsr_coroutine $3, ($2), 0"), exp0=0))

    # Floating-point conditional branches (SRM v6 §4.9: bit-level sign/zero test, no trap on NaN/denorm!)
    def _fp_is_zero(x: int) -> bool:
        return (x & 0x7fffffffffffffff) == 0
    fbr_preds = {
        "fbeq": lambda x: _fp_is_zero(x),
        "fbne": lambda x: not _fp_is_zero(x),
        "fblt": lambda x: ((x >> 63) == 1) and not _fp_is_zero(x),
        "fble": lambda x: ((x >> 63) == 1) or _fp_is_zero(x),
        "fbge": lambda x: ((x >> 63) == 0) or _fp_is_zero(x),
        "fbgt": lambda x: ((x >> 63) == 0) and not _fp_is_zero(x),
    }
    fbr_inputs = [
        0x0000000000000000,  # +0.0
        0x8000000000000000,  # -0.0 (MUST compare equal to zero!)
        f64_bits(1.0),
        f64_bits(-1.0),
        0x0000000000000001,  # +denormal (non-zero, positive, no trap)
        0x8000000000000001,  # -denormal (non-zero, negative, no trap)
        0x7ff8000000000000,  # +qNaN (non-zero, bit 63 = 0 -> positive, no trap!)
        0xfff8000000000000,  # -qNaN (non-zero, bit 63 = 1 -> negative, no trap!)
    ]
    for mnem, pred in fbr_preds.items():
        tname = f"thk_fbr_{mnem}"
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            "\tlda\t$2, 1($31)",
            f"\t{mnem}\t$f1, 1f",
            "\tlda\t$2, 0($31)",
            "1:\tstq\t$2, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        op = _encode_one(f"{mnem} $f1, .")
        for idx, x in enumerate(fbr_inputs):
            flow_cases.append(_case(tname, f"flow.branch.fp.{mnem}.{idx}", "alpha.inst.fp_branch",
                                    op, in0=x, exp0=1 if pred(x) else 0))

    # RPCC and FETCH / FETCH_M (SRM v6 §4.11.3, §4.11.5: must not fault even on addr 0!)
    sb.add_thunk("thk_rpcc", [
        "\trpcc\t$1",
        "\trpcc\t$2",
        "\tcmpeq\t$1, $1, $3",
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_rpcc", "flow.branch.rpcc.0", "alpha.inst.rpcc_fetch",
                            _encode_one("rpcc $1"), exp0=1))

    sb.add_thunk("thk_fetch", [
        "\tldq\t$1, 40($16)",
        "\tfetch\t($1)",
        "\tfetch_m\t($1)",
        "\tfetch\t($31)",       # unmapped address 0 — MUST NOT fault!
        "\tfetch_m\t($31)",
        "\tlda\t$2, 1($31)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_fetch", "flow.branch.fetch.0", "alpha.inst.rpcc_fetch",
                            _encode_one("fetch ($1)"), exp0=1))

    sb.add_thunk("thk_rc_rs", [
        "\trs\t$1",
        "\trs\t$1",          # must be 1
        "\trc\t$2",          # must be 1
        "\trc\t$3",          # must be 0
        "\ttrapb",
        "\texcb",
        "\tmb",
        "\twmb",
        "\tsll\t$1, 2, $4",
        "\tsll\t$2, 1, $5",
        "\tbis\t$4, $5, $4",
        "\tbis\t$4, $3, $4", # expected 0b110 = 6
        "\tstq\t$4, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    flow_cases.append(_case("thk_rc_rs", "flow.branch.rc_rs.0", "alpha.inst.rc_rs_barriers",
                            _encode_one("rc $2"), exp0=6))
    sb.add_group("flow.branch", CAP_ALPHA_BASE, 0, 0, flow_cases)

    # 5. Arch edge cases ($31 & $f31 zero sinks)
    edge_cases = []
    sb.add_thunk("thk_r31_sink", [
        "\tldq\t$1, 0($16)",
        "\tldq\t$2, 8($16)",
        "\taddq\t$1, $2, $31",
        "\tstq\t$31, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    edge_cases.append(_case("thk_r31_sink", "arch.edge.r31_sink.0", "alpha.behav.r31_zero_sink",
                            _encode_one("addq $1, $2, $31"), in0=0x12345678, in1=0x87654321, exp0=0))
    sb.add_thunk("thk_f31_sink", [
        "\tldt\t$f1, 0($16)",
        "\tldt\t$f2, 8($16)",
        "\taddt\t$f1, $f2, $f31",
        "\tstt\t$f31, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    edge_cases.append(_case("thk_f31_sink", "arch.edge.f31_sink.0", "alpha.behav.f31_zero_sink",
                            _encode_one("addt $f1, $f2, $f31"), in0=f64_bits(1.5), in1=f64_bits(2.5), exp0=0))
    # SRM v6 §4.4.1-4.4.11: longword ops MUST ignore upper 32 bits of Ra and Rb
    nc_a, nc_b = 0x1234567800000005, 0xabcdef0100000003
    for mnem, exp in [
        ("addl",   8),
        ("subl",   2),
        ("s4addl", 23),
        ("mull",   15),
        ("addl/v", 8),
    ]:
        edge_cases.append(_case(
            f"thk_int_{_san(mnem)}", f"arch.edge.lw_hi32.{_san(mnem)}.0",
            "alpha.behav.longword_hi32_ignore", _encode_one(f"{mnem} $1, $2, $3"),
            in0=nc_a, in1=nc_b, exp0=exp,
        ))
    sb.add_group("arch.edge", CAP_ALPHA_BASE | CAP_ALPHA_FPU, 0, 0, edge_cases)

    # 6. IEEE-754 floating point (EV4-safe rounding: normal, /c, /d[normal,chopped])
    fp_cases = []
    fp_vals_s = fp_normal_values(rng, single=True, extra=6)
    fp_vals_t = fp_normal_values(rng, single=False, extra=6)
    FPCR_DYN = {RND_CHOPPED: 0 << 58, RND_MINUS: 1 << 58, RND_NORMAL: 2 << 58, RND_PLUS: 3 << 58}

    for fmt, single, fvals in (("s", True, fp_vals_s), ("t", False, fp_vals_t)):
        for op in ("add", "sub", "mul", "div"):
            for qual, mode in (("", RND_NORMAL), ("/c", RND_CHOPPED), ("/d", RND_NORMAL)):
                mnem = f"{op}{fmt}{qual}"
                tname = f"thk_fp_{_san(mnem)}"
                ins = f"{mnem} $f1, $f2, $f3"
                opcode = _encode_one(ins)
                sb.add_thunk(tname, [
                    "\tldt\t$f10, 16($16)",
                    "\tmt_fpcr\t$f10",
                    "\texcb",
                    "\tldt\t$f1, 0($16)",
                    "\tldt\t$f2, 8($16)",
                    f"\t{ins}",
                    "\ttrapb",
                    "\tstt\t$f3, 24($16)",
                    "\tret\t$31, ($26), 1",
                ])
                n = 0
                for _ in range(10):
                    a = rng.choice(fvals)
                    b = rng.choice(fvals)
                    if op == "div" and (b & ~(1 << 63)) == 0:
                        continue
                    try:
                        exp = ieee_arith_alpha(op, single, a, b, mode)
                    except FpTrap:
                        continue
                    fp_cases.append(_case(
                        tname, f"fp.ieee.{op}{fmt}.{_san(qual) or 'n'}.{n}",
                        "alpha.inst.fp_ieee_arith", opcode,
                        in0=a, in1=b, in2=FPCR_DYN[mode], exp0=exp,
                    ))
                    n += 1

    # Alpha underflow sign behavior (AARM §4.7.7.3): -1e-200 * 1e-200 without /u
    # Alpha architecture specifies true zero (+0.0) on underflow without /u;
    # QEMU keeps -0.0. Confirm on real DEC 3000/400 and AXPVME.
    a_unf, b_unf = f64_bits(-1e-200), f64_bits(1e-200)
    fp_cases.append(_case(
        "thk_fp_mult", "fp.ieee.underflow_sign.0", "alpha.behav.ev4_underflow_sign",
        _encode_one("mult $f1, $f2, $f3"),
        in0=a_unf, in1=b_unf, in2=FPCR_DYN[RND_NORMAL],
        exp0=0x0000000000000000,
    ))

    # IEEE compares
    for cmpop in ("cmpteq", "cmptlt", "cmptle", "cmptun"):
        tname = f"thk_fp_{cmpop}"
        ins = f"{cmpop} $f1, $f2, $f3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            "\tldt\t$f2, 8($16)",
            f"\t{ins}",
            "\tstt\t$f3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, (a, b) in enumerate([
            (f64_bits(1.0), f64_bits(1.0)),
            (f64_bits(-0.0), f64_bits(0.0)),
            (f64_bits(-2.5), f64_bits(1.5)),
            (f64_bits(3.5), f64_bits(1.5)),
        ]):
            va, _ = ieee_t_decode(a)
            vb, _ = ieee_t_decode(b)
            res = {"cmpteq": va == vb, "cmptlt": va < vb, "cmptle": va <= vb, "cmptun": False}[cmpop]
            fp_cases.append(_case(
                tname, f"fp.ieee.{cmpop}.{idx}", "alpha.inst.fp_ieee_cmp",
                opcode, in0=a, in1=b, exp0=0x4000000000000000 if res else 0,
            ))
        # SRM v6 §4.10.8: comparisons with +Inf / -Inf execute normally without trapping!
        pos_inf, neg_inf = 0x7ff0000000000000, 0xfff0000000000000
        inf_pairs = [
            (pos_inf, pos_inf, {"cmpteq": True,  "cmptlt": False, "cmptle": True,  "cmptun": False}),
            (neg_inf, pos_inf, {"cmpteq": False, "cmptlt": True,  "cmptle": True,  "cmptun": False}),
            (pos_inf, f64_bits(1.0), {"cmpteq": False, "cmptlt": False, "cmptle": False, "cmptun": False}),
            (neg_inf, f64_bits(-1.0), {"cmpteq": False, "cmptlt": True, "cmptle": True, "cmptun": False}),
        ]
        for j, (a, b, rmap) in enumerate(inf_pairs):
            fp_cases.append(_case(
                tname, f"fp.ieee.{cmpop}.inf.{j}", "alpha.inst.fp_ieee_cmp",
                opcode, in0=a, in1=b, exp0=0x4000000000000000 if rmap[cmpop] else 0,
            ))

    # IEEE conversions (cvtts, cvtst, cvttq [RN, /c, /d], cvtqs, cvtqt, cvtlq, cvtql, cvtql/v)
    cvt_specs = [
        ("cvtts",   "fp.ieee.cvtts",   lambda x: alpha_cvtts(x, RND_NORMAL),  [f64_bits(1.0 + 2**-24), f64_bits(-3.141592653589793)]),
        ("cvtts/c", "fp.ieee.cvtts.c", lambda x: alpha_cvtts(x, RND_CHOPPED), [f64_bits(1.0 + 2**-24), f64_bits(-3.141592653589793)]),
        ("cvtst",   "fp.ieee.cvtst",   lambda x: x,                           [0, 0x8000000000000000, f64_bits(1.5), f64_bits(-3.25), f64_bits(1.0 + 2**-23)]),
        ("cvttq",   "fp.ieee.cvttq.n", lambda x: alpha_cvttq(x, RND_NORMAL),  [f64_bits(2.5), f64_bits(3.5), f64_bits(-2.5), f64_bits(-3.5)]),
        ("cvttq/c", "fp.ieee.cvttq",   lambda x: alpha_cvttq(x, RND_CHOPPED), [f64_bits(3.9), f64_bits(-3.9), f64_bits(0.0)]),
        ("cvtqs",   "fp.ieee.cvtqs",   lambda x: alpha_cvtq_ieee(x, True, RND_NORMAL),  [0, 42, MASK64, 16777217]),
        ("cvtqs/c", "fp.ieee.cvtqs.c", lambda x: alpha_cvtq_ieee(x, True, RND_CHOPPED), [16777217, (-16777217) & MASK64]),
        ("cvtqt",   "fp.ieee.cvtqt",   lambda x: alpha_cvtq_ieee(x, False, RND_NORMAL), [0, -123456789 & MASK64, 0x7fffffffffffffff]),
        ("cvtqt/c", "fp.ieee.cvtqt.c", lambda x: alpha_cvtq_ieee(x, False, RND_CHOPPED), [0x7fffffffffffffff, 0x8000000000000001]),
        ("cvtlq",   "fp.ieee.cvtlq",   alpha_cvtlq, [0x4000000000000000, 0xc000000020000000, 0x0000000000000000]),
        ("cvtql",   "fp.ieee.cvtql",   alpha_cvtql, [0, 1, 0x7fffffff, 0x80000000, MASK64]),
        ("cvtql/v", "fp.ieee.cvtql.v", alpha_cvtql, [0, 0x7fffffff, 0xffffffff80000000, MASK64]),
    ]
    for mnem, cid_base, ref_fn, inputs in cvt_specs:
        tname = f"thk_fp_{_san(mnem)}"
        ins = f"{mnem} $f1, $f2"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            f"\t{ins}",
            "\ttrapb",
            "\tstt\t$f2, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, x in enumerate(inputs):
            fp_cases.append(_case(tname, f"{cid_base}.{idx}", "alpha.inst.fp_ieee_cvt",
                                  opcode, in0=x, exp0=ref_fn(x)))

    # FP misc: cpys, cpysn, cpyse, all 6 fcmov, lds/sts + MAP_S special exponents
    for mnem, fn in [
        ("cpys", lambda a, b: (a & (1 << 63)) | (b & ~(1 << 63))),
        ("cpysn", lambda a, b: ((~a) & (1 << 63)) | (b & ~(1 << 63))),
        ("cpyse", lambda a, b: (a & (0xfff << 52)) | (b & ((1 << 52) - 1))),
    ]:
        tname = f"thk_fp_{mnem}"
        ins = f"{mnem} $f1, $f2, $f3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            "\tldt\t$f2, 8($16)",
            f"\t{ins}",
            "\tstt\t$f3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        a, b = f64_bits(-2.5), f64_bits(3.25)
        fp_cases.append(_case(tname, f"fp.ieee.{mnem}.0", "alpha.inst.fp_misc", opcode, in0=a, in1=b, exp0=fn(a, b)))

    fcmov_preds = {
        "fcmoveq": lambda x: _fp_is_zero(x),
        "fcmovne": lambda x: not _fp_is_zero(x),
        "fcmovlt": lambda x: ((x >> 63) == 1) and not _fp_is_zero(x),
        "fcmovge": lambda x: ((x >> 63) == 0) or _fp_is_zero(x),
        "fcmovle": lambda x: ((x >> 63) == 1) or _fp_is_zero(x),
        "fcmovgt": lambda x: ((x >> 63) == 0) and not _fp_is_zero(x),
    }
    for mnem, pred in fcmov_preds.items():
        tname = f"thk_fp_{mnem}"
        ins = f"{mnem} $f1, $f2, $f3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            "\tldt\t$f2, 8($16)",
            "\tldt\t$f3, 16($16)",
            f"\t{ins}",
            "\tstt\t$f3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, x in enumerate([0, 0x8000000000000000, f64_bits(1.0), f64_bits(-1.0), 0x8000000000000001, 0x7ff8000000000000]):
            src, orig = 0x1111222233334444, 0x5555666677778888
            fp_cases.append(_case(tname, f"fp.ieee.fcmov.{mnem}.{idx}", "alpha.inst.fp_misc",
                                  opcode, in0=x, in1=src, in2=orig, exp0=src if pred(x) else orig))

    sb.add_thunk("thk_fp_lds_sts", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstl\t$2, 80($1)",
        "\tlds\t$f1, 80($1)",
        "\tsts\t$f1, 84($1)",
        "\tldl\t$3, 84($1)",
        "\tzapnot\t$3, 15, $3",
        "\tstq\t$3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    w32 = 0x3f800001
    fp_cases.append(_case("thk_fp_lds_sts", "fp.ieee.lds_sts.0", "alpha.inst.fp_misc",
                          _encode_one("lds $f1, 80($1)"), in0=w32, exp0=alpha_sts_mem(alpha_lds_reg(w32))))

    # LDS MAP_S exact 64-bit register layout (SRM v6 §2.2.6.1 Table 2-2, §4.8.3)
    sb.add_thunk("thk_fp_lds_map", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 0($16)",
        "\tstl\t$2, 80($1)",
        "\tlds\t$f1, 80($1)",
        "\tstt\t$f1, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    for idx, w in enumerate([0x00000000, 0x80000000, 0x00000001, 0x3f800000, 0x40000000, 0x7f800000, 0x7fc00001]):
        fp_cases.append(_case("thk_fp_lds_map", f"fp.ieee.lds_map.{idx}", "alpha.inst.fp_misc",
                              _encode_one("lds $f1, 80($1)"), in0=w, exp0=alpha_lds_reg(w)))

    # MF_FPCR / MT_FPCR: DYN roundtrip and INE/SUM status flag updates (SRM v6 §4.7.7)
    sb.add_thunk("thk_fpcr_dyn", [
        "\tldt\t$f10, 0($16)",
        "\texcb",
        "\tmt_fpcr\t$f10",
        "\texcb",
        "\tmf_fpcr\t$f11",
        "\texcb",
        "\tstt\t$f11, 24($16)",
        "\tldq\t$1, 24($16)",
        "\tsrl\t$1, 58, $1",
        "\tand\t$1, 3, $1",     # extract FPCR<DYN> bits <59:58>
        "\tstq\t$1, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    for idx, dyn in enumerate([0, 2]):
        fp_cases.append(_case("thk_fpcr_dyn", f"fp.ieee.fpcr.dyn.{idx}", "alpha.inst.fpcr",
                              _encode_one("mf_fpcr $f11"), in0=dyn << 58, exp0=dyn))

    sb.add_thunk("thk_fpcr_ine", [
        "\tldt\t$f10, 16($16)",  # clean FPCR with DYN=RN, status bits cleared
        "\texcb",
        "\tmt_fpcr\t$f10",
        "\texcb",
        "\tldt\t$f1, 0($16)",
        "\tldt\t$f2, 8($16)",
        "\taddt\t$f1, $f2, $f3",
        "\ttrapb",
        "\texcb",
        "\tmf_fpcr\t$f11",
        "\texcb",
        "\tstt\t$f11, 24($16)",
        "\tldq\t$1, 24($16)",
        "\tsrl\t$1, 56, $1",
        "\tand\t$1, 1, $1",     # FPCR<INE> bit 56
        "\tstq\t$1, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    fp_cases.append(_case("thk_fpcr_ine", "fp.ieee.fpcr.ine.exact", "alpha.inst.fpcr",
                          _encode_one("mf_fpcr $f11"),
                          in0=f64_bits(1.0), in1=f64_bits(2.0), in2=2 << 58, exp0=0))
    fp_cases.append(_case("thk_fpcr_ine", "fp.ieee.fpcr.ine.inexact", "alpha.inst.fpcr",
                          _encode_one("mf_fpcr $f11"),
                          in0=f64_bits(1.0), in1=f64_bits(1e-16), in2=2 << 58, exp0=1))

    sb.add_group("fp.ieee", CAP_ALPHA_BASE | CAP_ALPHA_FPU, 0, 0, fp_cases)

    # 7. IEEE +-infinity rounding (EV5/EV6 only; skipped on EV4!)
    inf_cases = []
    for mnem, op in (("addt/m", "add"), ("subt/m", "sub")):
        tname = f"thk_fp_{_san(mnem)}"
        ins = f"{mnem} $f1, $f2, $f3"
        opcode = _encode_one(ins)
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)",
            "\tldt\t$f2, 8($16)",
            f"\t{ins}",
            "\ttrapb",
            "\tstt\t$f3, 24($16)",
            "\tret\t$31, ($26), 1",
        ])
        for idx, (a, b) in enumerate([
            (f64_bits(1.0), f64_bits(1.0 / 3.0)),
            (f64_bits(-1.0), f64_bits(1.0 / 3.0)),
            (f64_bits(1.0), f64_bits(-1.0)),
        ]):
            exp = ieee_arith_alpha(op, False, a, b, RND_MINUS)
            inf_cases.append(_case(tname, f"fp.ieee_inf.{_san(mnem)}.{idx}", "alpha.inst.fp_ieee_inf_round",
                                   opcode, in0=a, in1=b, exp0=exp))
    # Dynamic +Inf rounding (FPCR<DYN> = 3 with addt/d, subt/d)
    for op in ("add", "sub"):
        tname = f"thk_fp_{op}t_d"
        opcode = _encode_one(f"{op}t/d $f1, $f2, $f3")
        for idx, (a, b) in enumerate([
            (f64_bits(1.0), f64_bits(1.0 / 3.0)),
            (f64_bits(-1.0), f64_bits(1.0 / 3.0)),
        ]):
            exp = ieee_arith_alpha(op, False, a, b, RND_PLUS)
            inf_cases.append(_case(tname, f"fp.ieee_inf.{op}t_dp.{idx}", "alpha.inst.fp_ieee_inf_round",
                                   opcode, in0=a, in1=b, in2=FPCR_DYN[RND_PLUS], exp0=exp))
    sb.add_group("fp.ieee_inf", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_INF_RND, 0, 0, inf_cases)

    # 8. VAX floating point (F, G, D converts, compares, and LDF/STF/LDG/STG memory layout)
    vax_cases = []
    from fractions import Fraction
    vax_f_vals = [vax_pack(Fraction(x), "f") for x in (1, -1, 2, 3, -5)] + [vax_pack(Fraction(1, 3), "f")]
    vax_g_vals = [vax_pack(Fraction(x), "g") for x in (1, -1, 2, 3, -5)] + [vax_pack(Fraction(1, 3), "g")]
    for fmt, vvals, dec in (("f", vax_f_vals, vax_f_decode), ("g", vax_g_vals, vax_g_decode)):
        for op in ("add", "sub", "mul", "div"):
            mnem = f"{op}{fmt}"
            tname = f"thk_vax_{mnem}"
            ins = f"{mnem} $f1, $f2, $f3"
            opcode = _encode_one(ins)
            sb.add_thunk(tname, [
                "\tldt\t$f1, 0($16)",
                "\tldt\t$f2, 8($16)",
                f"\t{ins}",
                "\ttrapb",
                "\tstt\t$f3, 24($16)",
                "\tret\t$31, ($26), 1",
            ])
            for idx, (a, b) in enumerate([(vvals[0], vvals[3]), (vvals[1], vvals[5]), (vvals[4], vvals[2])]):
                va, vb = dec(a), dec(b)
                r = {"add": va + vb, "sub": va - vb, "mul": va * vb, "div": va / vb}[op]
                vax_cases.append(_case(tname, f"fp.vax.{mnem}.{idx}", "alpha.inst.fp_vax",
                                       opcode, in0=a, in1=b, exp0=vax_pack(r, fmt, RND_VAX)))

    # VAX chopped rounding (/c)
    for fmt, vvals, dec in (("f", vax_f_vals, vax_f_decode), ("g", vax_g_vals, vax_g_decode)):
        mnem = f"add{fmt}/c"
        tname = f"thk_vax_{_san(mnem)}"
        ins = f"{mnem} $f1, $f2, $f3"
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)", "\tldt\t$f2, 8($16)", f"\t{ins}", "\ttrapb", "\tstt\t$f3, 24($16)", "\tret\t$31, ($26), 1",
        ])
        a, b = vvals[0], vvals[5]
        vax_cases.append(_case(tname, f"fp.vax.add{fmt}.c.0", "alpha.inst.fp_vax",
                               _encode_one(ins), in0=a, in1=b,
                               exp0=vax_pack(dec(a) + dec(b), fmt, RND_CHOPPED)))

    # All 3 VAX compares: cmpgeq, cmpglt, cmpgle
    for cmpop, pred in [
        ("cmpgeq", lambda a, b: a == b),
        ("cmpglt", lambda a, b: a < b),
        ("cmpgle", lambda a, b: a <= b),
    ]:
        tname = f"thk_vax_{cmpop}"
        ins = f"{cmpop} $f1, $f2, $f3"
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)", "\tldt\t$f2, 8($16)", f"\t{ins}", "\tstt\t$f3, 24($16)", "\tret\t$31, ($26), 1",
        ])
        for idx, (a, b) in enumerate([(vax_g_vals[1], vax_g_vals[0]), (vax_g_vals[0], vax_g_vals[0]), (vax_g_vals[3], vax_g_vals[0])]):
            vax_cases.append(_case(tname, f"fp.vax.cmpg.{cmpop}.{idx}", "alpha.inst.fp_vax",
                                   _encode_one(ins), in0=a, in1=b,
                                   exp0=0x4000000000000000 if pred(vax_g_decode(a), vax_g_decode(b)) else 0))

    # All VAX conversions: cvtgf, cvtgd, cvtdg, cvtgq, cvtgq/c, cvtqf, cvtqg
    vax_d_third = vax_pack(Fraction(1, 3), "d", RND_VAX)
    vax_g_half = vax_pack(Fraction(5, 2), "g", RND_VAX)
    vax_g_nhalf = vax_pack(Fraction(-5, 2), "g", RND_VAX)
    vax_cvt_specs = [
        ("cvtgf",   "fp.vax.cvt.gf",   lambda x: vax_pack(vax_g_decode(x), "f", RND_VAX), [vax_g_vals[5], vax_g_vals[4]]),
        ("cvtgd",   "fp.vax.cvt.gd",   lambda x: vax_pack(vax_g_decode(x), "d", RND_VAX), [vax_g_vals[0], vax_g_vals[5]]),
        ("cvtdg",   "fp.vax.cvt.dg",   lambda x: vax_pack(vax_d_decode(x), "g", RND_VAX), [vax_d_third, vax_pack(Fraction(-7, 4), "d", RND_VAX)]),
        ("cvtgq",   "fp.vax.cvt.gq",   lambda x: alpha_cvtgq(x, RND_VAX),                 [vax_g_half, vax_g_nhalf, vax_g_vals[3]]),
        ("cvtgq/c", "fp.vax.cvt.gqc",  lambda x: alpha_cvtgq(x, RND_CHOPPED),             [vax_g_half, vax_g_nhalf]),
        ("cvtqf",   "fp.vax.cvt.qf",   lambda x: vax_pack(Fraction(sext(x, 64)), "f", RND_VAX), [0, 42, (-7) & MASK64]),
        ("cvtqg",   "fp.vax.cvt.qg",   lambda x: vax_pack(Fraction(sext(x, 64)), "g", RND_VAX), [0, 123456789, (-987654321) & MASK64]),
    ]
    for mnem, cid_base, ref_fn, inputs in vax_cvt_specs:
        tname = f"thk_vax_{_san(mnem)}"
        ins = f"{mnem} $f1, $f2"
        sb.add_thunk(tname, [
            "\tldt\t$f1, 0($16)", f"\t{ins}", "\ttrapb", "\tstt\t$f2, 24($16)", "\tret\t$31, ($26), 1",
        ])
        for idx, x in enumerate(inputs):
            vax_cases.append(_case(tname, f"{cid_base}.{idx}", "alpha.inst.fp_vax",
                                   _encode_one(ins), in0=x, exp0=ref_fn(x)))

    # VAX memory ops: LDF/STF (MAP_F incl. exp=0xff!) and LDG/STG (16-bit word-swap)
    sb.add_thunk("thk_vax_ldf", [
        "\tldq\t$1, 40($16)", "\tldq\t$2, 0($16)", "\tstl\t$2, 104($1)",
        "\tldf\t$f1, 104($1)", "\tstt\t$f1, 24($16)", "\tret\t$31, ($26), 1",
    ])
    for idx, m32 in enumerate([0x00000000, 0x00000080, 0x00004080, 0x12347fff, 0xabcd8080]):
        vax_cases.append(_case("thk_vax_ldf", f"fp.vax.ldf_stf.ldf.{idx}", "alpha.inst.fp_vax_mem",
                               _encode_one("ldf $f1, 104($1)"), in0=m32, exp0=alpha_ldf_reg(m32)))
    sb.add_thunk("thk_vax_stf", [
        "\tldq\t$1, 40($16)", "\tldq\t$2, 0($16)", "\tstl\t$2, 104($1)",
        "\tldf\t$f1, 104($1)", "\tstf\t$f1, 108($1)",
        "\tldl\t$3, 108($1)", "\tzapnot\t$3, 15, $3", "\tstq\t$3, 24($16)", "\tret\t$31, ($26), 1",
    ])
    vax_cases.append(_case("thk_vax_stf", "fp.vax.ldf_stf.stf.0", "alpha.inst.fp_vax_mem",
                           _encode_one("stf $f1, 108($1)"), in0=0x12347fff, exp0=alpha_stf_mem(alpha_ldf_reg(0x12347fff))))

    sb.add_thunk("thk_vax_ldg", [
        "\tldq\t$1, 40($16)", "\tldq\t$2, 0($16)", "\tstq\t$2, 112($1)",
        "\tldg\t$f1, 112($1)", "\tstt\t$f1, 24($16)", "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_vax_stg", [
        "\tldq\t$1, 40($16)", "\tldq\t$2, 0($16)", "\tstq\t$2, 112($1)",
        "\tldg\t$f1, 112($1)", "\tstg\t$f1, 120($1)",
        "\tldq\t$3, 120($1)", "\tstq\t$3, 24($16)", "\tret\t$31, ($26), 1",
    ])
    vax_cases.append(_case("thk_vax_ldg", "fp.vax.ldg_stg.ldg.0", "alpha.inst.fp_vax_mem",
                           _encode_one("ldg $f1, 112($1)"), in0=0x1111222233334444, exp0=alpha_ldg_reg(0x1111222233334444)))
    vax_cases.append(_case("thk_vax_stg", "fp.vax.ldg_stg.stg.0", "alpha.inst.fp_vax_mem",
                           _encode_one("stg $f1, 120($1)"), in0=0x1111222233334444, exp0=alpha_stg_mem(alpha_ldg_reg(0x1111222233334444))))
    # Place EV56/EV6 extensions & SMC before fp.vax so qemu-alpha (which aborts on VAX FP) runs them!
    sb.add_group("cpu.bwx", CAP_ALPHA_BASE | CAP_ALPHA_BWX, 0, 0, [
        _case("thk_a_bwx", "cpu.bwx.ldst_sext.0", "alpha.inst.bwx",
              _encode_one("sextb $3, $4"), exp0=0x00857f84),
    ])
    sb.add_group("cpu.cix", CAP_ALPHA_BASE | CAP_ALPHA_CIX, 0, 0, [
        _case("thk_a_cix", "cpu.cix.pop_lz_tz.0", "alpha.inst.cix_mvi_fix",
              _encode_one("ctpop $1, $2"), in0=0x00000001000000f0,
              exp0=(5 << 16) | (31 << 8) | 4),
    ])
    sb.add_group("cpu.fix", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_FIX, 0, 0, [
        _case("thk_a_fix", "cpu.fix.sqrtt_itoft_ftoit.0", "alpha.inst.cix_mvi_fix",
              _encode_one("sqrtt $f0, $f1"), in0=f64_bits(49.0), exp0=f64_bits(7.0)),
        _case("thk_a_fix_s", "cpu.fix.sqrts_itofs_ftois.0", "alpha.inst.cix_mvi_fix",
              _encode_one("sqrts $f0, $f1"), in0=0x41800000, exp0=0x40800000),
    ])
    mvi_a = 0x1020304050607080
    mvi_b = 0x8070605040302010
    mvi_exp = ((0x8070605050607080 ^ 0x0000005000000010) + 0x200) & MASK64
    sb.add_group("cpu.mvi", CAP_ALPHA_BASE | CAP_ALPHA_MVI, 0, 0, [
        _case("thk_a_mvi", "cpu.mvi.minmax_perr_pk.0", "alpha.inst.cix_mvi_fix",
              _encode_one("perr $1, $2, $5"), in0=mvi_a, in1=mvi_b, exp0=mvi_exp),
    ])
    sb.add_group("behav.smc_imb", CAP_ALPHA_BASE, 0, 0, [
        _case("thk_a_smc_imb", "behav.smc_imb.0", "alpha.behav.smc_imb_invalidation",
              0x00000086, exp0=0x1122),
    ])
    sb.add_group("fp.vax", CAP_ALPHA_BASE | CAP_ALPHA_FPU, 0, 0, vax_cases)

    # 9. Trap tests (require CAP_ALPHA_TRAPS — run on testalphapal, SRM, and POSIX!)
    trap_cases = []
    trap_arith_specs = [
        ("addl/v", "trap.arith.addl_v", "alpha.inst.addl_v", 0x7fffffff, 1),
        ("subl/v", "trap.arith.subl_v", "alpha.inst.subl_v", 0xffffffff80000000, 1),
        ("addq/v", "trap.arith.addq_v", "alpha.inst.addq_v", 0x7fffffffffffffff, 1),
        ("subq/v", "trap.arith.subq_v", "alpha.inst.subq_v", 0x8000000000000000, 1),
        ("mull/v", "trap.arith.mull_v", "alpha.inst.mull_v", 0x40000000, 4),
        ("mulq/v", "trap.arith.mulq_v", "alpha.inst.mulq_v", 0x4000000000000000, 4),
    ]
    for mnem, cid, spec, a, b in trap_arith_specs:
        tname = f"thk_int_{_san(mnem)}"
        trap_cases.append(_case(
            tname, f"{cid}.0", spec, _encode_one(f"{mnem} $1, $2, $3"),
            in0=a, in1=b, exp0=0x0060, exp_trap=OG_TRAP_ARITH,
        ))
    # FP traps: CMPTUN on NaN (SRM v6 §4.10.8), CVTQL/V overflow, CVTTQ/V overflow
    sb.add_thunk("thk_trap_cmptun_nan", [
        "\tldt\t$f1, 0($16)", "\tldt\t$f2, 8($16)",
        "\tcmptun\t$f1, $f2, $f3", "\ttrapb",
        "\tstt\t$f3, 24($16)", "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_cmptun_nan", "trap.fp.cmptun_nan.0", "alpha.inst.fp_ieee_cmp",
                            _encode_one("cmptun $f1, $f2, $f3"),
                            in0=0x7ff8000000000000, in1=f64_bits(1.0), exp0=0x0060, exp_trap=OG_TRAP_ARITH))
    trap_cases.append(_case("thk_fp_cvtql_v", "trap.fp.cvtql_v.0", "alpha.inst.fp_ieee_cvt",
                            _encode_one("cvtql/v $f1, $f2"),
                            in0=0x0000000100000000, exp0=0x0060, exp_trap=OG_TRAP_ARITH))
    sb.add_thunk("thk_trap_cvttq_v", [
        "\tldt\t$f1, 0($16)", "\tcvttq/v\t$f1, $f2", "\ttrapb",
        "\tstt\t$f2, 24($16)", "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_cvttq_v", "trap.fp.cvttq_v.0", "alpha.inst.fp_ieee_cvt",
                            _encode_one("cvttq/v $f1, $f2"),
                            in0=f64_bits(1e20), exp0=0x0060, exp_trap=OG_TRAP_ARITH))

    # Reserved opcode -> OPCDEC (0x13e0)
    sb.add_thunk("thk_trap_opcdec", [
        "\t.long\t0x04000000",
        "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_opcdec", "trap.illegal.opcdec.0", "alpha.behav.opcdec_trap",
                            0x04000000, exp0=0x13e0, exp_trap=OG_TRAP_ILLEGAL))
    # Unaligned ldq, ldl, ldt -> UNALIGN (0x11e0)
    sb.add_thunk("thk_trap_unalign_ldq", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 3($1)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_trap_unalign_ldl", [
        "\tldq\t$1, 40($16)",
        "\tldl\t$2, 1($1)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_trap_unalign_ldt", [
        "\tldq\t$1, 40($16)",
        "\tldt\t$f2, 2($1)",
        "\tstt\t$f2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_unalign_ldq", "trap.mem.unalign_ldq.0", "alpha.behav.unalign_trap",
                            _encode_one("ldq $2, 3($1)"), exp0=0x11e0, exp_trap=OG_TRAP_UNALIGN))
    trap_cases.append(_case("thk_trap_unalign_ldl", "trap.mem.unalign_ldl.0", "alpha.behav.unalign_trap",
                            _encode_one("ldl $2, 1($1)"), exp0=0x11e0, exp_trap=OG_TRAP_UNALIGN))
    trap_cases.append(_case("thk_trap_unalign_ldt", "trap.mem.unalign_ldt.0", "alpha.behav.unalign_trap",
                            _encode_one("ldt $f2, 2($1)"), exp0=0x11e0, exp_trap=OG_TRAP_UNALIGN))
    sb.add_group("trap.core", CAP_ALPHA_BASE | CAP_ALPHA_TRAPS, 0, 0, trap_cases)

    # 10. EV4-only trap test: addt/m raises FEN (0x17e0) on EV4 (excluded on EV5/EV6!)
    ev4_fen_cases = [
        _case("thk_fp_addt_m", "trap.fp.ev4_inf_fen.0", "alpha.inst.fp_ieee_inf_round",
              _encode_one("addt/m $f1, $f2, $f3"),
              in0=f64_bits(1.0), in1=f64_bits(2.0), exp0=0x17e0, exp_trap=OG_TRAP_FEN),
    ]
    sb.add_group("trap.ev4_fen", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_TRAPS,
                 CAP_ALPHA_INF_RND, 0, ev4_fen_cases)

    # Cross-generation guards:
    # - Ignored / architectural hint opcodes (AMASK, IMPLVER, FETCH) MUST NOT trap on EV4/EV5/EV6!
    # - BWX (SEXTB/SEXTW) and CIX (CTPOP) MUST trap OPCDEC (0x13e0 / SIGILL) on EV4/EV5!
    sb.add_thunk("thk_a_hints", [
        "\tlda\t$1, 0x1ff($31)",
        "\tamask\t$1, $2",              # EV4/EV5: ignored -> returns $1 (0x1ff); never traps!
        "\timplver\t$3",                # EV4: 0, EV5: 1, EV6: 2; never traps!
        "\t.long\t0x601e8000",          # FETCH 0($30): architectural hint NOP
        "\tlda\t$0, 0x5a($31)",
        "\tstq\t$0, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_a_g_sextb", ["\t.long\t0x73e00000", "\tret\t$31, ($26), 1"])  # sextb $31, $0 (BWX)
    sb.add_thunk("thk_a_g_sextw", ["\t.long\t0x73e00020", "\tret\t$31, ($26), 1"])  # sextw $31, $0 (BWX)
    sb.add_thunk("thk_a_g_ctpop", ["\t.long\t0x73e00600", "\tret\t$31, ($26), 1"])  # ctpop $31, $0 (CIX)

    sb.add_group("guard.alpha_hints", CAP_ALPHA_BASE, 0, 0, [
        _case("thk_a_hints", "guard.alpha_hints.amask_implver_fetch", "alpha.behav.gen_guard",
              0x601e8000, exp0=0x5a),
    ])
    sb.add_group("guard.no_bwx", CAP_ALPHA_BASE | CAP_ALPHA_TRAPS, CAP_ALPHA_BWX, 0, [
        _case("thk_a_g_sextb", "guard.no_bwx.sextb", "alpha.behav.gen_guard",
              0x73e00000, exp0=0x13e0, exp_trap=OG_TRAP_ILLEGAL),
        _case("thk_a_g_sextw", "guard.no_bwx.sextw", "alpha.behav.gen_guard",
              0x73e00020, exp0=0x13e0, exp_trap=OG_TRAP_ILLEGAL),
    ])
    sb.add_group("guard.no_cix", CAP_ALPHA_BASE | CAP_ALPHA_TRAPS, CAP_ALPHA_CIX, 0, [
        _case("thk_a_g_ctpop", "guard.no_cix.ctpop", "alpha.behav.gen_guard",
              0x73e00600, exp0=0x13e0, exp_trap=OG_TRAP_ILLEGAL),
    ])

    # =========================================================================
    # 12. EV56/EV6 Extensions (BWX, CIX, FIX, MVI) & Architectural Behaviors
    # =========================================================================
    # 12a. BWX: LDBU, LDWU, STB, STW, SEXTB, SEXTW
    sb.add_thunk("thk_a_bwx", [
        "\tldq\t$1, 40($16)",           # scratch
        "\tlda\t$2, 0x85($31)",
        "\tstb\t$2, 1($1)",
        "\tldbu\t$3, 1($1)",            # 0x0000000000000085
        "\tsextb\t$3, $4",              # 0xffffffffffffff85
        "\tlda\t$5, 0x7f00($31)",
        "\tlda\t$5, 0x101($5)",         # 0x8001
        "\tstw\t$5, 2($1)",
        "\tldwu\t$6, 2($1)",            # 0x8001
        "\tsextw\t$6, $7",              # 0xffffffffffff8001
        "\txor\t$4, $7, $0",            # 0x0000000000008084
        "\tsll\t$3, 16, $3",
        "\tbis\t$0, $3, $0",            # 0x00858084
        "\tstq\t$0, 24($16)",
        "\tret\t$31, ($26), 1",
    ])

    # 12b. CIX: CTPOP, CTLZ, CTTZ
    sb.add_thunk("thk_a_cix", [
        "\tldq\t$1, 0($16)",
        "\tctpop\t$1, $2",
        "\tctlz\t$1, $3",
        "\tcttz\t$1, $4",
        "\tsll\t$2, 16, $2",
        "\tsll\t$3, 8, $3",
        "\tbis\t$2, $3, $0",
        "\tbis\t$0, $4, $0",
        "\tstq\t$0, 24($16)",
        "\tret\t$31, ($26), 1",
    ])

    # 12c. FIX: ITOFT, SQRTT, FTOIT (and ITOFS, SQRTS, FTOIS)
    sb.add_thunk("thk_a_fix", [
        "\tldq\t$1, 0($16)",
        "\titoft\t$1, $f0",
        "\tsqrtt\t$f0, $f1",
        "\ttrapb",
        "\tftoit\t$f1, $2",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_a_fix_s", [
        "\tldq\t$1, 0($16)",
        "\titofs\t$1, $f0",
        "\tsqrts\t$f0, $f1",
        "\ttrapb",
        "\tftois\t$f1, $2",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])

    # 12d. MVI: MAXUB8, PERR, PKLB, UNPKBL
    sb.add_thunk("thk_a_mvi", [
        "\tldq\t$1, 0($16)",
        "\tldq\t$2, 8($16)",
        "\tmaxub8\t$1, $2, $3",
        "\tpklb\t$2, $4",
        "\tunpkbl\t$4, $4",
        "\tperr\t$1, $2, $5",
        "\txor\t$3, $4, $0",
        "\taddq\t$0, $5, $0",
        "\tstq\t$0, 24($16)",
        "\tret\t$31, ($26), 1",
    ])

    # 12e. Self-modifying code + CALL_PAL IMB (0x86): patch live code in scratch
    sb.add_thunk("thk_a_smc_imb", [
        "\tlda\t$30, -16($30)",
        "\tstq\t$26, 0($30)",
        "\tldq\t$1, 40($16)",           # scratch buffer
        "\tldah\t$2, 0x201f($31)",
        "\tlda\t$2, 0x0055($2)",        # lda $0, 0x0055($31)
        "\tstl\t$2, 0($1)",
        "\tldah\t$3, 0x6bfb($31)",
        "\tlda\t$3, -32767($3)",        # 0x6bfa8001: ret $31, ($26), 1
        "\tstl\t$3, 4($1)",
        "\tcall_pal\t0x86",             # IMB
        "\tjsr\t$26, ($1), 0",          # warm I-cache / TB with 0x0055
        "\tldq\t$1, 40($16)",
        "\tldah\t$2, 0x201f($31)",
        "\tlda\t$2, 0x1122($2)",        # overwrite with lda $0, 0x1122($31)
        "\tstl\t$2, 0($1)",
        "\tcall_pal\t0x86",             # IMB must invalidate I-stream!
        "\tjsr\t$26, ($1), 0",          # must return 0x1122
        "\tstq\t$0, 24($16)",
        "\tldq\t$26, 0($30)",
        "\tlda\t$30, 16($30)",
        "\tret\t$31, ($26), 1",
    ])

    # 12f. FP /SUI inexact trap & RS/RC lock_flag behavior
    sb.add_thunk("thk_a_addt_sui", [
        "\tldt\t$f0, 0($16)",
        "\tldt\t$f1, 8($16)",
        "\taddt/sui\t$f0, $f1, $f2",
        "\ttrapb",
        "\tstt\t$f2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    sb.add_thunk("thk_a_rc_rs", [
        "\trs\t$1",                     # set intr_flag
        "\trc\t$2",                     # read (1) and clear
        "\trc\t$3",                     # read (0) and clear
        "\tsll\t$2, 4, $2",
        "\tbis\t$2, $3, $0",            # 0x10
        "\tstq\t$0, 24($16)",
        "\tret\t$31, ($26), 1",
    ])

    sb.add_group("behav.fp_sui_rc", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_TRAPS, 0, 0, [
        _case("thk_a_addt_sui", "behav.fp_sui.inexact", "alpha.behav.fp_inexact_sui_trap",
              _encode_one("addt/sui $f0, $f1, $f2"),
              in0=f64_bits(1.0), in1=f64_bits(2.0 ** -60),
              exp0=0x0060, exp_trap=OG_TRAP_ARITH),
        _case("thk_a_rc_rs", "behav.rc_rs.set_clear", "alpha.behav.rc_rs_rei_clear",
              _encode_one("rs $1"), exp0=0x10),
    ])

    cov = load_coverage("alpha")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "alpha",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
