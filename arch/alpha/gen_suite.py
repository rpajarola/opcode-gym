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
    alpha_cvtlq,
    alpha_cvtq_ieee,
    alpha_cvtql,
    alpha_cvttq,
    alpha_cvtts,
    alpha_lds_reg,
    alpha_sts_mem,
    ieee_arith_alpha,
    ieee_t_decode,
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

    # IEEE conversions (cvtts, cvttq, cvtqs, cvtqt, cvtlq, cvtql)
    cvt_specs = [
        ("cvtts", "fp.ieee.cvtts", lambda x: alpha_cvtts(x, RND_NORMAL), [f64_bits(1.0 + 2**-24), f64_bits(-3.141592653589793)]),
        ("cvttq/c", "fp.ieee.cvttq", lambda x: alpha_cvttq(x, RND_CHOPPED), [f64_bits(3.9), f64_bits(-3.9), f64_bits(0.0)]),
        ("cvtqs", "fp.ieee.cvtqs", lambda x: alpha_cvtq_ieee(x, True, RND_NORMAL), [0, 42, MASK64, 16777217]),
        ("cvtqt", "fp.ieee.cvtqt", lambda x: alpha_cvtq_ieee(x, False, RND_NORMAL), [0, -123456789 & MASK64, 0x7fffffffffffffff]),
        ("cvtlq", "fp.ieee.cvtlq", alpha_cvtlq, [0x4000000000000000, 0xc000000020000000, 0x0000000000000000]),
        ("cvtql", "fp.ieee.cvtql", alpha_cvtql, [0, 1, 0x7fffffff, 0x80000000, MASK64]),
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

    # FP misc: cpys, cpysn, cpyse, fcmov, lds/sts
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

    sb.add_thunk("thk_fp_fcmovlt", [
        "\tldt\t$f1, 0($16)",
        "\tldt\t$f2, 8($16)",
        "\tldt\t$f3, 16($16)",
        "\tfcmovlt\t$f1, $f2, $f3",
        "\tstt\t$f3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    fp_cases.append(_case("thk_fp_fcmovlt", "fp.ieee.fcmov.0", "alpha.inst.fp_misc",
                          _encode_one("fcmovlt $f1, $f2, $f3"),
                          in0=f64_bits(-1.0), in1=0x1111222233334444, in2=0x5555666677778888, exp0=0x1111222233334444))
    fp_cases.append(_case("thk_fp_fcmovlt", "fp.ieee.fcmov.1", "alpha.inst.fp_misc",
                          _encode_one("fcmovlt $f1, $f2, $f3"),
                          in0=f64_bits(-0.0), in1=0x1111222233334444, in2=0x5555666677778888, exp0=0x5555666677778888))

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
    sb.add_group("fp.ieee_inf", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_INF_RND, 0, 0, inf_cases)

    # 8. VAX floating point (F and G)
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

    sb.add_thunk("thk_vax_cmpglt", [
        "\tldt\t$f1, 0($16)",
        "\tldt\t$f2, 8($16)",
        "\tcmpglt\t$f1, $f2, $f3",
        "\tstt\t$f3, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    vax_cases.append(_case("thk_vax_cmpglt", "fp.vax.cmpg.0", "alpha.inst.fp_vax",
                           _encode_one("cmpglt $f1, $f2, $f3"),
                           in0=vax_g_vals[1], in1=vax_g_vals[0], exp0=0x4000000000000000))

    sb.add_thunk("thk_vax_cvtgf", [
        "\tldt\t$f1, 0($16)",
        "\tcvtgf\t$f1, $f2",
        "\tstt\t$f2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    vax_cases.append(_case("thk_vax_cvtgf", "fp.vax.cvt.0", "alpha.inst.fp_vax",
                           _encode_one("cvtgf $f1, $f2"),
                           in0=vax_g_vals[5], exp0=vax_pack(vax_g_decode(vax_g_vals[5]), "f", RND_VAX)))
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
    # Reserved opcode -> OPCDEC (0x13e0)
    sb.add_thunk("thk_trap_opcdec", [
        "\t.long\t0x04000000",
        "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_opcdec", "trap.illegal.opcdec.0", "alpha.behav.opcdec_trap",
                            0x04000000, exp0=0x13e0, exp_trap=OG_TRAP_ILLEGAL))
    # Unaligned ldq -> UNALIGN (0x11e0)
    sb.add_thunk("thk_trap_unalign_ldq", [
        "\tldq\t$1, 40($16)",
        "\tldq\t$2, 3($1)",
        "\tstq\t$2, 24($16)",
        "\tret\t$31, ($26), 1",
    ])
    trap_cases.append(_case("thk_trap_unalign_ldq", "trap.mem.unalign_ldq.0", "alpha.behav.unalign_trap",
                            _encode_one("ldq $2, 3($1)"), exp0=0x11e0, exp_trap=OG_TRAP_UNALIGN))
    sb.add_group("trap.core", CAP_ALPHA_BASE | CAP_ALPHA_TRAPS, 0, 0, trap_cases)

    # 10. EV4-only trap test: addt/m raises FEN (0x17e0) on EV4 (excluded on EV5/EV6!)
    ev4_fen_cases = [
        _case("thk_fp_addt_m", "trap.fp.ev4_inf_fen.0", "alpha.inst.fp_ieee_inf_round",
              _encode_one("addt/m $f1, $f2, $f3"),
              in0=f64_bits(1.0), in1=f64_bits(2.0), exp0=0x17e0, exp_trap=OG_TRAP_FEN),
    ]
    sb.add_group("trap.ev4_fen", CAP_ALPHA_BASE | CAP_ALPHA_FPU | CAP_ALPHA_TRAPS,
                 CAP_ALPHA_INF_RND, 0, ev4_fen_cases)

    cov = load_coverage("alpha")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "alpha",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
