"""
Intel i860 (80860XR & 80860XP) instruction set & behavior test suite generator
for opcode-gym (MIT License).

Covers Core Integer ALU (with exact PSR.CC & EPSR.OF semantics), Logical & Shift
(including PSR.SC + SHRD), Core & FP Load/Store (including 128-bit fld.q/fst.q
with ++ auto-increment & 3-stage pfld), Control Flow (non-delayed bc/bnc/bte/btne,
taken-delayed bc.t/bnc.t, BLA loop with PSR.LCC), Scalar & Pipelined IEEE-754 FPU,
Dual-Operation FMA (PFAM/PFSM/PFMAM/PFMSM with KR/KI/T), 3D Graphics Unit
(fiadd/fisub, fzchks/fzchkl + PSR.PM, faddp/faddz/form + MERGE, pst.d),
Dual-Instruction Mode (d. prefix), Big-Endian Data Mode (EPSR.BE), SMC, and
Hardware Traps (IT trap/intovr, DAT misaligned/DB watchpoint, FT FP trap).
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
    ieee_arith_alpha,
    ieee_t_decode,
    round_to_int,
)
from tools.asm.i860 import I860Assembler
from tools.coverage import compute_counts, load_coverage

# Capability bits
CAP_I860_BASE = 1 << 0
CAP_I860_FPU = 1 << 1
CAP_I860_GFX = 1 << 2
CAP_I860_DIM = 1 << 3
CAP_I860_XP = 1 << 4
CAP_I860_TRAPS = 1 << 7

# OG_TRAP_* constants (matching core/harness.h)
OG_TRAP_NONE = 0
OG_TRAP_ARITH = 1
OG_TRAP_ILLEGAL = 2
OG_TRAP_UNALIGN = 3
OG_TRAP_MEM = 5
OG_TRAP_OTHER = 7


def _enc(insn: str) -> int:
    a = I860Assembler()
    a.add_source(".text\n\t" + insn + "\n")
    img = a.assemble()
    return struct.unpack_from("<I", img.data, 0)[0]


def _san(s: str) -> str:
    return s.replace(".", "_").replace("/", "_")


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
        "opcode": opcode & MASK32,
        "in0": in0 & MASK64,
        "in1": in1 & MASK64,
        "in2": in2 & MASK64,
        "exp0": exp0 & MASK64,
        "exp_trap": exp_trap,
        "quirk_mask": quirk_mask,
        "quirk_exp0": quirk_exp0 & MASK64,
    }


def _f32_arith(op: str, a_bits: int, b_bits: int) -> int:
    a = struct.unpack("<f", struct.pack("<I", a_bits & MASK32))[0]
    b = struct.unpack("<f", struct.pack("<I", b_bits & MASK32))[0]
    if op == "fadd":
        r = a + b
    elif op == "fsub":
        r = a - b
    elif op == "fmul":
        r = a * b
    else:
        raise ValueError(op)
    return struct.unpack("<I", struct.pack("<f", r))[0]


def _fmlow_dd(a_bits: int, b_bits: int) -> int:
    ma = (1 << 52) | (a_bits & ((1 << 52) - 1))
    mb = (1 << 52) | (b_bits & ((1 << 52) - 1))
    prod = ma * mb
    lo53 = prod & ((1 << 53) - 1)
    msb = (prod >> 105) & 1
    return (msb << 53) | lo53


def _i860_alu_flags(op: str, a: int, b: int) -> tuple[int, int, int]:
    """Return (res32, cc, of) per Intel i860 PRM §7.4."""
    ua, ub = a & MASK32, b & MASK32
    sa, sb = sext(ua, 32), sext(ub, 32)
    if op == "addu":
        full = ua + ub
        res = full & MASK32
        c31 = (full >> 32) & 1
        return res, c31, c31
    if op == "adds":
        full = sa + sb
        res = full & MASK32
        of = 1 if (full < -0x80000000 or full > 0x7fffffff) else 0
        cc = 1 if full < 0 else 0
        return res, cc, of
    if op == "subu":
        full = ua + ((~ub) & MASK32) + 1
        res = full & MASK32
        c31 = (full >> 32) & 1  # 1 iff ua >= ub
        return res, c31, 1 - c31
    if op == "subs":
        full = sa - sb
        res = full & MASK32
        of = 1 if (full < -0x80000000 or full > 0x7fffffff) else 0
        cc = 1 if sa < sb else 0  # PRM §7.4: CC set if src2 > src1
        return res, cc, of
    raise ValueError(op)


class I860SuiteBuilder:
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

    def add_thunk(self, name: str, body: list[str], align: int = 2) -> None:
        if name not in self.thunks:
            self.thunks[name] = (align, body)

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
        arch_lbl = self.intern("i860")
        lines = [
            "/* Auto-generated Intel i860 test suite (MIT License). */",
            ".text",
        ]
        for name, (al, body) in self.thunks.items():
            lines.append(f".align {al}")
            lines.append(f"{name}:")
            lines.extend(body)
            lines.append("")

        lines.append(".rodata")
        lines.append(".align 2")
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
        lines.append(".globl og_i860_suite")
        lines.append("og_i860_suite:")
        lines.append(
            f"\t.quad {len(self.groups)}, {cov_counts['inst_tested']}, {cov_counts['inst_total']}, "
            f"{cov_counts['behav_tested']}, {cov_counts['behav_total']}"
        )
        lines.append(f"\t.long {arch_lbl}, og_groups")
        lines.append("")
        return "\n".join(lines) + "\n"


def build_i860_suite(seed: int = 0x860860) -> tuple[str, dict]:
    rng = random.Random(seed)
    sb = I860SuiteBuilder()

    # =========================================================================
    # 1. int.alu — addu, adds, subu, subs (reg & imm16) + exact PSR.CC & EPSR.OF
    # =========================================================================
    alu_cases: list[dict] = []
    alu_pairs = [
        (0, 0),
        (1, 2),
        (2, 1),
        (0xffffffff, 1),          # unsigned carry, signed -1 + 1 = 0
        (0x7fffffff, 1),          # signed ovf! adds CC=0 (+2^31 >= 0), OF=1!
        (0x80000000, 0x80000000), # signed ovf! adds CC=1 (-2^32 < 0), OF=1!
        (0x80000000, 1),          # subs ovf! CC=1 (-2^31 < 1), OF=1!
        (0x7fffffff, 0xffffffff), # subs 0x7fffffff - (-1) -> ovf! CC=0, OF=1!
        (0x12345678, 0x9abcdef0),
    ]
    for mnem in ("addu", "adds", "subu", "subs"):
        tname = f"thk_alu_{mnem}"
        ins = f"{mnem} r17, r18, r19"
        sb.add_thunk(tname, [
            "\tld.l\t0(r16), r17",
            "\tld.l\t8(r16), r18",
            f"\t{ins}",
            "\tld.c\tpsr, r20",
            "\tshr\t2, r20, r20",
            "\tand\t1, r20, r20",      # bit 0 = CC
            "\tld.c\tepsr, r21",
            "\tshr\t24, r21, r21",
            "\tand\t1, r21, r21",      # bit 0 = OF
            "\tshl\t1, r21, r21",
            "\tor\tr20, r21, r20",     # hi = (OF << 1) | CC
            "\tst.l\tr19, 24(r16)",
            "\tst.l\tr20, 28(r16)",
            "\tbri\tr1",
            "\tnop",
        ])
        op = _enc(ins)
        for idx, (a, b) in enumerate(alu_pairs):
            res, cc, of = _i860_alu_flags(mnem, a, b)
            alu_cases.append(_case(
                tname, f"int.alu.{mnem}.{idx}", "i860.inst.alu", op,
                in0=a, in1=b, exp0=(((of << 1) | cc) << 32) | res,
            ))

    # Immediate forms (signed 16-bit sign-extended!)
    for mnem, imm in [("addu", -5), ("adds", -5), ("subu", 10), ("subs", -10)]:
        tname = f"thk_alui_{mnem}"
        ins = f"{mnem} {imm}, r18, r19"
        sb.add_thunk(tname, [
            "\tld.l\t0(r16), r18",
            f"\t{ins}",
            "\tld.c\tpsr, r20",
            "\tshr\t2, r20, r20",
            "\tand\t1, r20, r20",
            "\tld.c\tepsr, r21",
            "\tshr\t24, r21, r21",
            "\tand\t1, r21, r21",
            "\tshl\t1, r21, r21",
            "\tor\tr20, r21, r20",
            "\tst.l\tr19, 24(r16)",
            "\tst.l\tr20, 28(r16)",
            "\tbri\tr1",
            "\tnop",
        ])
        res, cc, of = _i860_alu_flags(mnem, imm & MASK32, 3)
        alu_cases.append(_case(
            tname, f"int.alu.imm.{mnem}.0", "i860.inst.alu", _enc(ins),
            in0=3, exp0=(((of << 1) | cc) << 32) | res,
        ))
    sb.add_group("int.alu", CAP_I860_BASE, 0, 0, alu_cases)

    # =========================================================================
    # 2. int.logic_shift — Logical ops (+ CC=zero) & Shifts (+ PSR.SC & SHRD)
    # =========================================================================
    ls_cases: list[dict] = []
    for mnem, fn in [
        ("and",    lambda a, b: a & b),
        ("andnot", lambda a, b: (~a) & b),
        ("or",     lambda a, b: a | b),
        ("xor",    lambda a, b: a ^ b),
    ]:
        tname = f"thk_log_{mnem}"
        ins = f"{mnem} r17, r18, r19"
        sb.add_thunk(tname, [
            "\tld.l\t0(r16), r17",
            "\tld.l\t8(r16), r18",
            f"\t{ins}",
            "\tld.c\tpsr, r20",
            "\tshr\t2, r20, r20",
            "\tand\t1, r20, r20",      # CC = (res == 0)
            "\tst.l\tr19, 24(r16)",
            "\tst.l\tr20, 28(r16)",
            "\tbri\tr1",
            "\tnop",
        ])
        op = _enc(ins)
        for idx, (a, b) in enumerate([(0xa5a51234, 0x0f0f5678), (0x12345678, 0x12345678)]):
            r = fn(a, b) & MASK32
            cc = 1 if r == 0 else 0
            ls_cases.append(_case(tname, f"int.logic.{mnem}.{idx}", "i860.inst.logic_shift",
                                  op, in0=a, in1=b, exp0=(cc << 32) | r))

    # Immediate & High-16 logical ops (zero-extended!)
    sb.add_thunk("thk_log_imm_hi", [
        "\tld.l\t0(r16), r17",          # 0x12345678
        "\tand\t0x0ff0, r17, r18",      # 0x00000670
        "\tandh\t0x0ff0, r17, r19",     # 0x02300000
        "\tor\t0x000a, r18, r18",       # 0x0000067a
        "\torh\t0x8000, r19, r19",      # 0x82300000
        "\tandnot\t0x0070, r18, r18",   # 0x0000060a
        "\tandnoth\t0x0200, r19, r19",  # 0x80300000
        "\txor\t0x00ff, r18, r18",      # 0x000006f5
        "\txorh\t0x8000, r19, r19",     # 0x00300000
        "\tor\tr18, r19, r20",          # 0x003006f5
        "\tst.l\tr20, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    ls_cases.append(_case("thk_log_imm_hi", "int.logic.imm_hi.0", "i860.inst.logic_shift",
                          _enc("andnoth 0x0200, r19, r19"), in0=0x12345678, exp0=0x003006f5))

    # Shifts: shl, shr (+ PSR.SC), shra, shrd
    for mnem, fn in [
        ("shl",  lambda s, v: (v << (s & 31)) & MASK32),
        ("shr",  lambda s, v: (v & MASK32) >> (s & 31)),
        ("shra", lambda s, v: (sext(v, 32) >> (s & 31)) & MASK32),
    ]:
        tname = f"thk_sh_{mnem}"
        ins = f"{mnem} r17, r18, r19"
        sb.add_thunk(tname, [
            "\tld.l\t0(r16), r17",      # shift count
            "\tld.l\t8(r16), r18",      # value
            f"\t{ins}",
            "\tst.l\tr19, 24(r16)",
            "\tst.l\tr0, 28(r16)",
            "\tbri\tr1",
            "\tnop",
        ])
        for idx, (s, v) in enumerate([(0, 0x80000001), (4, 0x81234567), (31, 0x80000001), (37, 0x81234567)]):
            ls_cases.append(_case(tname, f"int.shift.{mnem}.{idx}", "i860.inst.logic_shift",
                                  _enc(ins), in0=s, in1=v, exp0=fn(s, v)))

    sb.add_thunk("thk_shrd", [
        "\tld.l\t0(r16), r17",          # hi word (src1)
        "\tld.l\t8(r16), r18",          # lo word (src2)
        "\tld.l\t16(r16), r19",         # count -> sets PSR.SC via shr
        "\tshr\tr19, r0, r0",           # PSR.SC = r19 & 31
        "\tshrd\tr17, r18, r20",        # ((r17 << 32 | r18) >> SC) & MASK32
        "\tld.c\tpsr, r21",
        "\tshr\t17, r21, r21",
        "\tand\t31, r21, r21",          # read back PSR.SC!
        "\tst.l\tr20, 24(r16)",
        "\tst.l\tr21, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    for idx, (hi, lo, sc) in enumerate([
        (0x12345678, 0x9abcdef0, 0),
        (0x12345678, 0x9abcdef0, 4),
        (0x12345678, 0x9abcdef0, 17),
        (0x80000001, 0x00000000, 31),
    ]):
        res = (((hi << 32) | lo) >> (sc & 31)) & MASK32
        ls_cases.append(_case("thk_shrd", f"int.shift.shrd.{idx}", "i860.inst.logic_shift",
                              _enc("shrd r17, r18, r20"), in0=hi, in1=lo, in2=sc,
                              exp0=((sc & 31) << 32) | res))
    sb.add_group("int.logic_shift", CAP_I860_BASE, 0, 0, ls_cases)

    # =========================================================================
    # 3. mem.loadstore — ld/st .b/.s/.l, fld/fst .l/.d/.q ++, pfld, ixfr/fxfr, flush
    # =========================================================================
    mem_cases: list[dict] = []
    sb.add_thunk("thk_mem_int", [
        "\tld.l\t40(r16), r17",         # scratch (16-byte aligned)
        "\tld.l\t0(r16), r18",          # 0x81828384
        "\tst.l\tr18, 0(r17)",
        "\tld.b\t0(r17), r19",          # sign-ext 0x84 -> 0xffffff84
        "\tld.b\t3(r17), r20",          # sign-ext 0x81 -> 0xffffff81
        "\tld.s\t0(r17), r21",          # sign-ext 0x8384 -> 0xffff8384
        "\tadds\t2, r0, r22",
        "\tld.s\tr22(r17), r23",        # reg-indexed ld.s -> 0xffff8182
        "\tst.b\tr20, 4(r17)",          # store 0x81 at +4
        "\tst.b\tr19, 5(r17)",          # store 0x84 at +5
        "\tst.s\tr23, 6(r17)",          # store 0x8182 at +6
        "\tld.l\t4(r17), r24",          # 0x81828481
        "\txor\tr19, r21, r25",         # 0xffffff84 ^ 0xffff8384 = 0x00007c00
        "\tst.l\tr24, 24(r16)",
        "\tst.l\tr25, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    mem_cases.append(_case("thk_mem_int", "mem.loadstore.int_bsl.0", "i860.inst.loadstore",
                           _enc("ld.s r22(r17), r23"), in0=0x81828384,
                           exp0=(0x00007c00 << 32) | 0x81828481))

    # fld.l / fld.d / fld.q + fst.l / fst.d / fst.q with ++ auto-increment + flush
    sb.add_thunk("thk_mem_fp_quad", [
        "\tld.l\t40(r16), r17",         # scratch (16-byte aligned)
        "\tld32\tr18, 0x11223344", "\tst.l\tr18, 0(r17)",
        "\tld32\tr18, 0x55667788", "\tst.l\tr18, 4(r17)",
        "\tld32\tr18, 0x99aabbcc", "\tst.l\tr18, 8(r17)",
        "\tld32\tr18, 0xddeeff00", "\tst.l\tr18, 12(r17)",
        "\tmov\tr17, r19",
        "\tfld.q\t0(r19)++, f4",        # loads f4..f7 (128 bits); r19 += 0
        "\tfld.q\t16(r19)++, f8",       # r19 += 16 (pre-increment! PRM §7.2!)
        "\tfst.q\tf4, 0(r19)",          # store f4..f7 at scratch+16
        "\tflush\t0(r19)++",
        "\tld.l\t16(r17), r20",         # 0x11223344
        "\tld.l\t28(r17), r21",         # 0xddeeff00
        "\tsubu\tr19, r17, r22",        # must be 16!
        "\txor\tr20, r22, r20",         # 0x11223354
        "\tst.l\tr20, 24(r16)",
        "\tst.l\tr21, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    mem_cases.append(_case("thk_mem_fp_quad", "mem.loadstore.fld_fst_q.0", "i860.inst.loadstore",
                           _enc("fld.q 16(r19)++, f8"), exp0=(0xddeeff00 << 32) | 0x11223354))

    # ixfr / fxfr
    sb.add_thunk("thk_mem_ixfr_fxfr", [
        "\tld.l\t0(r16), r17",
        "\tixfr\tr17, f4",
        "\tfxfr\tf4, r18",
        "\tst.l\tr18, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    mem_cases.append(_case("thk_mem_ixfr_fxfr", "mem.loadstore.ixfr_fxfr.0", "i860.inst.loadstore",
                           _enc("ixfr r17, f4"), in0=0xcafebabe, exp0=0xcafebabe))

    # pfld.l (3-stage pipelined FP load: 4th pfld returns 1st address's data!)
    sb.add_thunk("thk_mem_pfld", [
        "\tld.l\t40(r16), r17",
        "\tld32\tr18, 0x11111111", "\tst.l\tr18, 64(r17)",
        "\tld32\tr18, 0x22222222", "\tst.l\tr18, 68(r17)",
        "\tld32\tr18, 0x33333333", "\tst.l\tr18, 72(r17)",
        "\tpfld.l\t64(r17), f0",        # stage 1 <- 0x11111111
        "\tpfld.l\t68(r17), f0",        # stage 2 <- 0x11111111, stage 1 <- 0x22222222
        "\tpfld.l\t72(r17), f0",        # stage 3 <- 0x11111111, stage 2 <- 0x22222222
        "\tpfld.l\t64(r17), f4",        # f4 <- 0x11111111!
        "\tpfld.l\t64(r17), f5",        # f5 <- 0x22222222!
        "\tpfld.l\t64(r17), f6",        # f6 <- 0x33333333!
        "\tfxfr\tf4, r19",
        "\tfxfr\tf5, r20",
        "\tfxfr\tf6, r21",
        "\taddu\tr19, r20, r19",        # 0x33333333
        "\tst.l\tr19, 24(r16)",
        "\tst.l\tr21, 28(r16)",         # 0x33333333
        "\tbri\tr1",
        "\tnop",
    ])
    mem_cases.append(_case("thk_mem_pfld", "mem.loadstore.pfld_3stage.0", "i860.inst.loadstore",
                           _enc("pfld.l 64(r17), f4"), exp0=0x3333333333333333))
    sb.add_group("mem.loadstore", CAP_I860_BASE | CAP_I860_FPU, 0, 0, mem_cases)

    # =========================================================================
    # 4. ctl.flow — br, calli, bc/bnc, bc.t/bnc.t (annul!), bte/btne, bla + LCC
    # =========================================================================
    flow_cases: list[dict] = []
    # bc.t & bnc.t: delay slot runs ONLY when taken, is ANNULLED when NOT taken!
    sb.add_thunk("thk_flow_bct", [
        "\tld.l\t0(r16), r17",          # 0 -> CC=1 (and 0==0), 1 -> CC=0
        "\tadds\t10, r0, r18",          # init BEFORE setting CC!
        "\tand\tr17, r17, r0",          # CC = (r17 == 0)
        "\tbc.t\t1f",
        "\tadds\t7, r18, r18",          # runs ONLY if CC==1 -> 17; annulled if CC==0 -> 10!
        "\tadds\t100, r18, r18",        # runs only if CC==0 -> 110
        "1:\tand\tr17, r17, r0",        # re-establish CC
        "\tbnc.t\t2f",
        "\tadds\t3, r18, r18",          # runs ONLY if CC==0 -> 113; annulled if CC==1 -> 17!
        "\tadds\t200, r18, r18",        # runs only if CC==1 -> 217
        "2:\tst.l\tr18, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    flow_cases.append(_case("thk_flow_bct", "ctl.flow.bct_annul.cc1", "i860.inst.branches",
                            _enc("bc.t ."), in0=0, exp0=217))
    flow_cases.append(_case("thk_flow_bct", "ctl.flow.bct_annul.cc0", "i860.inst.branches",
                            _enc("bnc.t ."), in0=1, exp0=113))

    # bte / btne (reg & imm5, non-delayed) + calli
    sb.add_thunk("thk_flow_bte_calli", [
        "\tmov\tr1, r24",
        "\tadds\t5, r0, r17",
        "\tadds\t5, r0, r18",
        "\tadds\t0, r0, r19",
        "\tbte\tr17, r18, 1f",          # taken (non-delayed!)
        "\tadds\t100, r19, r19",        # MUST NOT run!
        "1:\tbtne\t5, r17, 2f",         # not taken (5 == 5)
        "\tadds\t1, r19, r19",          # r19 = 1
        "\tbtne\t6, r17, 3f",           # taken (6 != 5)
        "2:\tadds\t200, r19, r19",      # MUST NOT run!
        "3:\tcall\t4f",
        "\tnop",
        "4:\taddu\t16, r1, r20",        # address of sub_5: (+0 addu, +4 calli, +8 nop, +12 br, +16 nop? Let's use label diff!)
        "\tbr\t6f",
        "\tadds\t2, r19, r19",          # br delay slot runs -> r19 = 3!
        "5:\tadds\t4, r19, r19",
        "\tbri\tr1",
        "\tnop",
        "6:\tldaddr\tr20, .Lcalli_tgt",
        "\tcalli\tr20",
        "\tnop",
        "\tst.l\tr19, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr24",
        "\tnop",
        ".Lcalli_tgt:",
        "\tadds\t8, r19, r19",          # r19 = 11
        "\tbri\tr1",
        "\tnop",
    ])
    flow_cases.append(_case("thk_flow_bte_calli", "ctl.flow.bte_calli.0", "i860.inst.branches",
                            _enc("btne 6, r17, ."), exp0=11))

    # bla (Branch on LCC and Add): PRM §7.8 tests OLD LCC before updating LCC_temp.
    # Prime sets r18: 5->4, LCC=1. Then loop runs for r18 = 4->3 (LCC=1), 3->2 (1),
    # 2->1 (1), 1->0 (1), 0->-1 (LCC=0, still branches because old LCC was 1!),
    # -1->-2 (old LCC=0, falls through!). Delay slot sums updated r18:
    # 3 + 2 + 1 + 0 + (-1) + (-2) = 3; +10 = 13; final r18 = -2 (0xfffffffe).
    sb.add_thunk("thk_flow_bla", [
        "\tadds\t-1, r0, r17",          # increment = -1
        "\tadds\t5, r0, r18",           # counter = 5 -> prime makes it 4 and sets LCC=1
        "\tadds\t0, r0, r19",           # sum = 0
        "\tbla\tr17, r18, 1f",          # prime LCC=1 (r18: 5->4), target is 1f either way
        "\tnop",
        "1:\tbla\tr17, r18, 1b",        # 6 delay-slot iterations: r18 = 3,2,1,0,-1,-2
        "\taddu\tr18, r19, r19",        # sum = 3
        "\tadds\t10, r19, r19",         # 3 + 10 = 13
        "\tst.l\tr19, 24(r16)",
        "\tst.l\tr18, 28(r16)",         # final r18 = -2 (0xfffffffe)
        "\tbri\tr1",
        "\tnop",
    ])
    flow_cases.append(_case("thk_flow_bla", "ctl.flow.bla_lcc.0", "i860.inst.branches",
                            _enc("bla r17, r18, ."), exp0=(0xfffffffe << 32) | 13))
    sb.add_group("ctl.flow", CAP_I860_BASE, 0, 0, flow_cases)

    # =========================================================================
    # 5. arch.edge — r0 / f0 / f1 zero sinks & lock/unlock
    # =========================================================================
    sb.add_thunk("thk_zero_sinks", [
        "\tadds\t1234, r0, r0",
        "\tadds\t0x55, r0, r17",
        "\tixfr\tr17, f0",
        "\tixfr\tr17, f1",
        "\tfxfr\tf0, r18",
        "\tfxfr\tf1, r19",
        "\tlock",
        "\tld.l\t40(r16), r20",
        "\tld.l\t0(r20), r21",
        "\tunlock",
        "\tld.l\t0(r20), r21",
        "\tor\tr0, r18, r22",
        "\tor\tr22, r19, r22",
        "\tst.l\tr22, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr1",
        "\tnop",
    ])
    sb.add_group("arch.edge", CAP_I860_BASE | CAP_I860_FPU, 0, 0, [
        _case("thk_zero_sinks", "arch.edge.zero_sinks.0", "i860.behav.zero_sinks",
              _enc("ixfr r17, f0"), exp0=0),
    ])

    # =========================================================================
    # 6. fp.scalar — fadd/fsub/fmul (.ss/.dd/.sd), fmlow.dd, frcp, frsqr, fix,
    #                ftrunc, famov (.ds/.sd), FSR RM 0..3
    # =========================================================================
    fps_cases: list[dict] = []
    for mnem in ("fadd", "fsub", "fmul"):
        t_s = f"thk_fp_{mnem}_ss"
        sb.add_thunk(t_s, [
            "\tfld.l\t0(r16), f2", "\tfld.l\t8(r16), f4",
            f"\t{mnem}.ss\tf2, f4, f6",
            "\tfst.l\tf6, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
        ])
        for idx, (a, b) in enumerate([(f32_bits(1.5), f32_bits(2.25)), (f32_bits(-3.5), f32_bits(4.0))]):
            fps_cases.append(_case(t_s, f"fp.scalar.{mnem}_ss.{idx}", "i860.inst.fp_scalar",
                                   _enc(f"{mnem}.ss f2, f4, f6"), in0=a, in1=b, exp0=_f32_arith(mnem, a, b)))

        t_d = f"thk_fp_{mnem}_dd"
        sb.add_thunk(t_d, [
            "\tfld.d\t0(r16), f2", "\tfld.d\t8(r16), f4",
            f"\t{mnem}.dd\tf2, f4, f6",
            "\tfst.d\tf6, 24(r16)", "\tbri\tr1", "\tnop",
        ])
        op_m = {"fadd": "add", "fsub": "sub", "fmul": "mul"}[mnem]
        for idx, (a, b) in enumerate([(f64_bits(1.5), f64_bits(2.25)), (f64_bits(-123.456), f64_bits(0.125))]):
            fps_cases.append(_case(t_d, f"fp.scalar.{mnem}_dd.{idx}", "i860.inst.fp_scalar",
                                   _enc(f"{mnem}.dd f2, f4, f6"), in0=a, in1=b,
                                   exp0=ieee_arith_alpha(op_m, False, a, b, RND_NORMAL)))

    # Mixed precision fadd.sd & famov.ds / famov.sd
    sb.add_thunk("thk_fp_fadd_sd", [
        "\tfld.l\t0(r16), f2", "\tfld.l\t8(r16), f4",
        "\tfadd.sd\tf2, f4, f6",
        "\tfst.d\tf6, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    fps_cases.append(_case("thk_fp_fadd_sd", "fp.scalar.fadd_sd.0", "i860.inst.fp_scalar",
                           _enc("fadd.sd f2, f4, f6"), in0=f32_bits(1.5), in1=f32_bits(2.25),
                           exp0=f64_bits(3.75)))

    sb.add_thunk("thk_fp_famov_ds", [
        "\tfld.d\t0(r16), f2", "\tfamov.ds\tf2, f4",
        "\tfst.l\tf4, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
    ])
    fps_cases.append(_case("thk_fp_famov_ds", "fp.scalar.famov_ds.0", "i860.inst.fp_scalar",
                           _enc("famov.ds f2, f4"), in0=f64_bits(-3.25), exp0=f32_bits(-3.25)))

    # fmlow.dd (53x53 mantissa low product)
    sb.add_thunk("thk_fp_fmlow", [
        "\tfld.d\t0(r16), f2", "\tfld.d\t8(r16), f4",
        "\tfmlow.dd\tf2, f4, f6",
        "\tfst.d\tf6, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    a_ml, b_ml = f64_bits(1.5), f64_bits(1.75)
    fps_cases.append(_case("thk_fp_fmlow", "fp.scalar.fmlow.0", "i860.inst.fp_scalar",
                           _enc("fmlow.dd f2, f4, f6"), in0=a_ml, in1=b_ml, exp0=_fmlow_dd(a_ml, b_ml)))

    # frcp.dd (1/4.0 ~= 0.25 within 2^-7) & frsqr.dd (1/sqrt(4.0) ~= 0.5 within 2^-7)
    for mnem, lo_v, hi_v in [("frcp.dd", 0.24, 0.26), ("frsqr.dd", 0.49, 0.51)]:
        tname = f"thk_fp_{_san(mnem)}"
        sb.add_thunk(tname, [
            "\tfld.d\t0(r16), f2",
            f"\t{mnem}\tf2, f4",
            "\tfld.d\t8(r16), f6",      # lo bound
            "\tfld.d\t16(r16), f8",     # hi bound
            "\tpfgt.dd\tf4, f6, f0",    # f4 > lo?
            "\tbnc\t1f",
            "\tpfgt.dd\tf8, f4, f0",    # hi > f4?
            "\tbnc\t1f",
            "\tadds\t1, r0, r17",
            "\tbr\t2f", "\tnop",
            "1:\tadds\t0, r0, r17",
            "2:\tst.l\tr17, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
        ])
        fps_cases.append(_case(tname, f"fp.scalar.{_san(mnem)}.0", "i860.inst.fp_scalar",
                               _enc(f"{mnem} f2, f4"), in0=f64_bits(4.0),
                               in1=f64_bits(lo_v), in2=f64_bits(hi_v), exp0=1))

    # ftrunc.dd & fix.dd with all 4 FSR rounding modes (FSR<3:2>: 0=RN, 1=RM, 2=RP, 3=RZ)
    sb.add_thunk("thk_fp_ftrunc_dd", [
        "\tfld.d\t0(r16), f2", "\tftrunc.dd\tf2, f4",
        "\tfst.l\tf4, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
    ])
    fps_cases.append(_case("thk_fp_ftrunc_dd", "fp.scalar.ftrunc_dd.0", "i860.inst.fp_scalar",
                           _enc("ftrunc.dd f2, f4"), in0=f64_bits(-3.9), exp0=(-3) & MASK32))

    sb.add_thunk("thk_fp_fix_rm", [
        "\tixfr\tr0, f4",               # clear f4 so unimplemented fix cannot pass by stale reg
        "\tld.l\t8(r16), r17",          # RM << 2
        "\tst.c\tr17, fsr", "\tnop",
        "\tfld.d\t0(r16), f2",
        "\tfix.dd\tf2, f4",
        "\tst.c\tr0, fsr", "\tnop",
        "\tfst.l\tf4, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
    ])
    for idx, (rm_bits, fv, exp_i) in enumerate([
        (0 << 2,  2.5,  2),  # RN ties-to-even
        (0 << 2,  3.5,  4),
        (1 << 2, -2.1, -3),  # RM (-Inf)
        (2 << 2,  2.1,  3),  # RP (+Inf)
        (3 << 2, -2.9, -2),  # RZ (chop)
    ]):
        fps_cases.append(_case("thk_fp_fix_rm", f"fp.scalar.fix_rm.{idx}", "i860.inst.fp_scalar",
                               _enc("fix.dd f2, f4"), in0=f64_bits(fv), in1=rm_bits, exp0=exp_i & MASK32))
    sb.add_group("fp.scalar", CAP_I860_BASE | CAP_I860_FPU, 0, 0, fps_cases)

    # =========================================================================
    # 7. fp.pipe & fp.dualop — 3-stage A/M pipes, pfgt/pfle/pfeq, PFAM/PFSM
    # =========================================================================
    fpp_cases: list[dict] = []
    # 3-stage pipelined adder: push (1+2=3), (10+20=30), (100+200=300), then drain!
    sb.add_thunk("thk_fp_pfadd_3stage", [
        "\tfld.d\t0(r16), f2",          # 1.0
        "\tfld.d\t8(r16), f4",          # 2.0
        "\tfld.d\t16(r16), f6",         # 10.0
        "\tpfadd.dd\tf2, f4, f0",       # A1 <- 3.0
        "\tpfadd.dd\tf6, f4, f0",       # A2 <- 3.0, A1 <- 12.0
        "\tpfadd.dd\tf6, f6, f0",       # A3 <- 3.0, A2 <- 12.0, A1 <- 20.0
        "\tpfadd.dd\tf0, f0, f8",       # f8 <- 3.0!
        "\tpfadd.dd\tf0, f0, f10",      # f10 <- 12.0!
        "\tpfadd.dd\tf0, f0, f12",      # f12 <- 20.0!
        "\tfadd.dd\tf8, f10, f14",      # 15.0
        "\tfadd.dd\tf14, f12, f14",     # 35.0!
        "\tfst.d\tf14, 24(r16)",
        "\tbri\tr1", "\tnop",
    ])
    fpp_cases.append(_case("thk_fp_pfadd_3stage", "fp.pipe.pfadd_3stage.0", "i860.inst.fp_pipe_dualop",
                           _enc("pfadd.dd f2, f4, f0"), in0=f64_bits(1.0), in1=f64_bits(2.0),
                           in2=f64_bits(10.0), exp0=f64_bits(35.0)))

    # 2-stage pfmul.dd & 3-stage pfmul3.dd
    sb.add_thunk("thk_fp_pfmul", [
        "\tfld.d\t0(r16), f2",          # 3.0
        "\tfld.d\t8(r16), f4",          # 5.0
        "\tpfmul.dd\tf2, f4, f0",       # M1 <- 15.0
        "\tpfmul.dd\tf2, f2, f0",       # M2 <- 15.0, M1 <- 9.0
        "\tpfmul.dd\tf0, f0, f8",       # f8 <- 15.0 (2-stage latency for pfmul.dd!)
        "\tpfmul.dd\tf0, f0, f10",      # f10 <- 9.0
        "\tfadd.dd\tf8, f10, f12",      # 24.0
        "\tfst.d\tf12, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    fpp_cases.append(_case("thk_fp_pfmul", "fp.pipe.pfmul_dd.0", "i860.inst.fp_pipe_dualop",
                           _enc("pfmul.dd f2, f4, f0"), in0=f64_bits(3.0), in1=f64_bits(5.0),
                           exp0=f64_bits(24.0)))

    # pfgt.dd / pfle.dd / pfeq.dd exact PSR.CC sense (pfle clears CC if <=, sets CC if >!)
    sb.add_thunk("thk_fp_cmp_cc", [
        "\tfld.d\t0(r16), f2",
        "\tfld.d\t8(r16), f4",
        "\tpfgt.dd\tf2, f4, f0",
        "\tld.c\tpsr, r17", "\tshr\t2, r17, r17", "\tand\t1, r17, r17",
        "\tpfle.dd\tf2, f4, f0",
        "\tld.c\tpsr, r18", "\tshr\t2, r18, r18", "\tand\t1, r18, r18",
        "\tpfeq.dd\tf2, f4, f0",
        "\tld.c\tpsr, r19", "\tshr\t2, r19, r19", "\tand\t1, r19, r19",
        "\tshl\t2, r17, r17", "\tshl\t1, r18, r18",
        "\tor\tr17, r18, r17", "\tor\tr17, r19, r17",
        "\tst.l\tr17, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
    ])
    # (gt<<2)|(le_cc<<1)|eq:
    # 5 > 2: gt=1, le_cc=1 (not <=), eq=0 -> 6
    # 2 == 2: gt=0, le_cc=0 (<=), eq=1 -> 1
    # 1 < 2: gt=0, le_cc=0 (<=), eq=0 -> 0
    for idx, (a, b, exp) in enumerate([
        (f64_bits(5.0), f64_bits(2.0), 6),
        (f64_bits(2.0), f64_bits(2.0), 1),
        (f64_bits(1.0), f64_bits(2.0), 0),
    ]):
        fpp_cases.append(_case("thk_fp_cmp_cc", f"fp.pipe.cmp_cc.{idx}", "i860.inst.fp_pipe_dualop",
                               _enc("pfle.dd f2, f4, f0"), in0=a, in1=b, exp0=exp))
    sb.add_group("fp.pipe", CAP_I860_BASE | CAP_I860_FPU, 0, 0, fpp_cases)

    # Dual-Operation FMA (r2pt.dd loads KR & T; m12apm.dd multiplies src1*src2 while adding A_res+M_res!)
    sb.add_thunk("thk_fp_dualop", [
        "\tfld.d\t0(r16), f2",          # 3.0
        "\tfld.d\t8(r16), f4",          # 4.0
        "\tfld.d\t16(r16), f6",         # 5.0
        # Prime A-pipe with 0 and M-pipe with 3.0*4.0 = 12.0, then use m12apm.dd (A_res + M_res):
        "\tpfadd.dd\tf0, f0, f0",
        "\tpfadd.dd\tf0, f0, f0",
        "\tpfadd.dd\tf6, f0, f0",       # A1 <- 5.0
        "\tpfadd.dd\tf0, f0, f0",       # A2 <- 5.0
        "\tpfadd.dd\tf0, f0, f0",       # A3 <- 5.0 (ready as A_res!)
        "\tpfmul.dd\tf2, f4, f0",       # M1 <- 12.0
        "\tpfmul.dd\tf0, f0, f0",       # M2 <- 12.0 (ready as M_res!)
        "\tm12apm.dd\tf2, f6, f0",      # M1 <- 3.0*5.0=15.0; A1 <- A_res(5.0) + M_res(12.0) = 17.0!
        "\tpfadd.dd\tf0, f0, f0",       # A2 <- 17.0
        "\tpfadd.dd\tf0, f0, f0",       # A3 <- 17.0
        "\tpfadd.dd\tf0, f0, f8",       # f8 <- 17.0!
        "\tfst.d\tf8, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    sb.add_group("fp.dualop", CAP_I860_BASE | CAP_I860_FPU, 0, 0, [
        _case("thk_fp_dualop", "fp.dualop.m12apm.0", "i860.inst.fp_pipe_dualop",
              _enc("m12apm.dd f2, f6, f0"), in0=f64_bits(3.0), in1=f64_bits(4.0),
              in2=f64_bits(5.0), exp0=f64_bits(17.0)),
    ])

    # =========================================================================
    # 8. gfx.3d — fiadd/fisub, fzchks/fzchkl + PSR.PM, faddp/faddz/form, pst.d
    # =========================================================================
    gfx_cases: list[dict] = []
    sb.add_thunk("thk_gfx_fiadd_sub", [
        "\tfld.d\t0(r16), f2",
        "\tfld.d\t8(r16), f4",
        "\tfiadd.d\tf2, f4, f6",
        "\tfisub.d\tf6, f4, f8",        # back to in0
        "\tfst.d\tf6, 24(r16)",
        "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_fiadd_sub", "gfx.3d.fiadd_d.0", "i860.inst.graphics",
                           _enc("fiadd.d f2, f4, f6"),
                           in0=0x00000001ffffffff, in1=0x0000000200000001,
                           exp0=0x0000000400000000))

    # fzchks: 4x16-bit unsigned Z-check -> PSR.PM<7:4> = (src2[i] <= src1[i]), fdest[i] = min
    sb.add_thunk("thk_gfx_fzchks", [
        "\tfld.d\t0(r16), f2",          # src1 = [0x0100, 0x0500, 0x0300, 0x0900]
        "\tfld.d\t8(r16), f4",          # src2 = [0x0200, 0x0400, 0x0300, 0x0a00]
        "\tfzchks\tf2, f4, f6",         # min  = [0x0100, 0x0400, 0x0300, 0x0900]
        # PM[7..4]: lane3(0x200<=0x100)=0, lane2(0x400<=0x500)=1, lane1(0x300<=0x300)=1, lane0(0xa00<=0x900)=0 -> 0b0110 << 4 = 0x60!
        "\tld.c\tpsr, r17",
        "\tshr\t24, r17, r17",
        "\tand\t0xf0, r17, r17",        # 0x60
        "\tfst.d\tf6, 24(r16)",         # wait: verify both min and PM!
        "\tld.l\t24(r16), r18",         # lo word = 0x03000900
        "\tld.l\t28(r16), r19",         # hi word = 0x01000400
        "\txor\tr18, r19, r18",         # 0x02000d00
        "\tst.l\tr18, 24(r16)",
        "\tst.l\tr17, 28(r16)",         # hi = 0x60
        "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_fzchks", "gfx.3d.fzchks_pm.0", "i860.inst.graphics",
                           _enc("fzchks f2, f4, f6"),
                           in0=0x0100050003000900, in1=0x0200040003000a00,
                           exp0=(0x60 << 32) | (0x03000900 ^ 0x01000400)))

    # fzchkl: 2x32-bit unsigned Z-check -> PSR.PM<7:6>
    sb.add_thunk("thk_gfx_fzchkl", [
        "\tfld.d\t0(r16), f2",          # src1 = [0x00000100, 0x00000500]
        "\tfld.d\t8(r16), f4",          # src2 = [0x00000200, 0x00000400]
        "\tfzchkl\tf2, f4, f6",         # min  = [0x00000100, 0x00000400], PM[7]=0, PM[6]=1 -> 0x40
        "\tld.c\tpsr, r17",
        "\tshr\t24, r17, r17",
        "\tand\t0xc0, r17, r17",        # 0x40
        "\tfst.d\tf6, 24(r16)",
        "\tld.l\t24(r16), r18",         # 0x00000400
        "\tld.l\t28(r16), r19",         # 0x00000100
        "\tor\tr18, r19, r18",          # 0x00000500
        "\tst.l\tr18, 24(r16)",
        "\tst.l\tr17, 28(r16)",         # hi = 0x40
        "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_fzchkl", "gfx.3d.fzchkl_pm.0", "i860.inst.graphics",
                           _enc("fzchkl f2, f4, f6"),
                           in0=0x0000010000000500, in1=0x0000020000000400,
                           exp0=(0x40 << 32) | 0x00000500))

    # faddz + form (Z-buffer merge into MERGE reg, then OR out and clear MERGE)
    sb.add_thunk("thk_gfx_faddz_form", [
        "\tform\tf0, f0",               # clear MERGE
        "\tfld.d\t0(r16), f2",          # 0x1111000022220000
        "\tfld.d\t8(r16), f4",          # 0x3333000044440000
        "\tfaddz\tf2, f0, f6",          # MERGE = 0x1111000022220000
        "\tfaddz\tf4, f0, f6",          # MERGE = 0x3333111144442222
        "\tform\tf0, f8",               # f8 = 0x3333111144442222, MERGE = 0
        "\tfst.d\tf8, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_faddz_form", "gfx.3d.faddz_form.0", "i860.inst.graphics",
                           _enc("faddz f2, f0, f6"),
                           in0=0x1111000022220000, in1=0x3333000044440000,
                           exp0=0x3333111144442222))

    # faddp (PS=0: 8-bit pixels) + form
    sb.add_thunk("thk_gfx_faddp_form", [
        "\tld.c\tpsr, r17",
        "\tandnoth\t0x00c0, r17, r17",  # PS = 00 (bits 23:22 = 8-bit pixels)
        "\tst.c\tr17, psr", "\tnop",
        "\tform\tf0, f0",               # clear MERGE
        "\tfld.d\t0(r16), f2",          # 0xaa00bb00cc00dd00
        "\tfld.d\t8(r16), f4",          # 0x1100220033004400
        "\tfaddp\tf2, f0, f6",          # MERGE = 0xaa00bb00cc00dd00
        "\tfaddp\tf4, f0, f6",          # MERGE = 0x11aa22bb33cc44dd
        "\tform\tf0, f8",
        "\tfst.d\tf8, 24(r16)", "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_faddp_form", "gfx.3d.faddp_form.0", "i860.inst.graphics",
                           _enc("faddp f2, f0, f6"),
                           in0=0xaa00bb00cc00dd00, in1=0x1100220033004400,
                           exp0=0x11aa22bb33cc44dd))

    # pst.d masked pixel store (PS=1 -> 16-bit pixels: 4 pixels controlled by PM[3:0]!)
    sb.add_thunk("thk_gfx_pst_d", [
        "\tld.l\t40(r16), r17",         # scratch
        "\tfld.d\t0(r16), f2",          # initial mem = 0xaaaa_bbbb_cccc_dddd
        "\tfst.d\tf2, 128(r17)",
        "\tfld.d\t8(r16), f4",          # new pixels  = 0x1111_2222_3333_4444
        # Set PSR.PS = 01 (16-bit pixels, bit 22) and PSR.PM = 0x05 (lanes 0 & 2 enabled, bits 24 & 26!)
        "\tld.c\tpsr, r18",
        "\tandnoth\t0xffc0, r18, r18",
        "\torh\t0x0540, r18, r18",      # PM=0x05 (bits 31:24), PS=01 (bits 23:22)
        "\tst.c\tr18, psr", "\tnop",
        "\tpst.d\tf4, 128(r17)",        # updates lanes 0 & 2 -> 0xaaaa_2222_cccc_4444!
        "\tfld.d\t128(r17), f6",
        "\tfst.d\tf6, 24(r16)",
        "\tandnoth\t0xffc0, r18, r18",
        "\tst.c\tr18, psr", "\tnop",
        "\tbri\tr1", "\tnop",
    ])
    gfx_cases.append(_case("thk_gfx_pst_d", "gfx.3d.pst_d_masked.0", "i860.inst.graphics",
                           _enc("pst.d f4, 128(r17)"),
                           in0=0xaaaabbbbccccdddd, in1=0x1111222233334444,
                           exp0=0xaaaa2222cccc4444))
    sb.add_group("gfx.3d", CAP_I860_BASE | CAP_I860_FPU | CAP_I860_GFX, 0, 0, gfx_cases)

    # =========================================================================
    # 9. cpu.dual_insn — Dual-Instruction Mode (d. prefix on 8-byte pairs)
    # =========================================================================
    sb.add_thunk("thk_dual_insn", [
        "\tfld.l\t0(r16), f2",          # 2.0f
        "\tfld.l\t8(r16), f4",          # 3.0f
        "\tadds\t0, r0, r18",
        "\t.align\t3",                  # MUST be 8-byte aligned for dual-instruction pairs!
        # Pair 0 (transition in: executes sequentially in single mode, arms DIM for next pair!)
        "\td.fnop",                     # Wait: d. prefix requires an FP op! Use d.famov.ss f0, f0
    ], align=3)
    # Replace thunk cleanly with d.famov.ss f0, f0!
    sb.thunks["thk_dual_insn"] = (3, [
        "\tfld.l\t0(r16), f2",          # 2.0f
        "\tfld.l\t8(r16), f4",          # 3.0f
        "\tadds\t0, r0, r18",
        "\t.align\t3",                  # 8-byte aligned!
        # Pair 0 (entry transition: D=1 arms DIM for Pair 1!)
        "\td.famov.ss\tf0, f0",
        "\tadds\t10, r18, r18",         # r18 = 10
        # Pair 1 (DUAL MODE: FP + Core in parallel!)
        "\td.fadd.ss\tf2, f4, f6",      # f6 = 5.0f
        "\tadds\t20, r18, r18",         # r18 = 30
        # Pair 2 (exit transition: D=0 STILL runs in dual mode, returns to single mode at Pair 3!)
        "\tfadd.ss\tf6, f4, f8",        # f8 = 8.0f (0x41000000)
        "\tadds\t30, r18, r18",         # r18 = 60
        # Back in Single-Instruction Mode!
        "\tadds\t40, r18, r18",         # r18 = 100
        "\tfst.l\tf8, 24(r16)",         # lo = 0x41000000
        "\tst.l\tr18, 28(r16)",         # hi = 100
        "\tbri\tr1", "\tnop",
    ])
    sb.add_group("cpu.dual_insn", CAP_I860_BASE | CAP_I860_FPU | CAP_I860_DIM, 0, 0, [
        _case("thk_dual_insn", "cpu.dual_insn.enter_exec_exit.0", "i860.behav.dual_insn_mode",
              _enc("d.fadd.ss f2, f4, f6"), in0=f32_bits(2.0), in1=f32_bits(3.0),
              exp0=(100 << 32) | f32_bits(8.0)),
    ])

    # =========================================================================
    # 10. behav.big_endian — EPSR.BE=1 reverses data within 64-bit doublewords
    # =========================================================================
    sb.add_thunk("thk_big_endian", [
        "\tld.l\t40(r16), r17",         # scratch (8-byte aligned!)
        "\tld32\tr18, 0x04030201", "\tst.l\tr18, 0(r17)",  # LE bytes 0..3: 01 02 03 04
        "\tld32\tr18, 0x08070605", "\tst.l\tr18, 4(r17)",  # LE bytes 4..7: 05 06 07 08
        # Switch to Big-Endian Data Mode (EPSR.BE = bit 23 = 0x00800000)!
        "\tld.c\tepsr, r19",
        "\torh\t0x0080, r19, r20",
        "\tst.c\tr20, epsr", "\tnop",
        # In BE mode (PRM §4.1):
        #   ld.b 0(r17) accesses phys byte 0^7 = 7 (0x08)!
        #   ld.l 0(r17) accesses phys word 0^4 = 4 (LE word 0x08070605)!
        "\tld.b\t0(r17), r21",          # 0x08
        "\tld.l\t0(r17), r22",          # 0x08070605
        # Immediately restore Little-Endian Data Mode BEFORE writing ctx!
        "\tst.c\tr19, epsr", "\tnop",
        "\tst.l\tr22, 24(r16)",
        "\tst.l\tr21, 28(r16)",
        "\tbri\tr1", "\tnop",
    ])
    sb.add_group("behav.big_endian", CAP_I860_BASE | CAP_I860_TRAPS, 0, 0, [
        _case("thk_big_endian", "behav.big_endian.epsr_be.0", "i860.behav.big_endian_mode",
              _enc("ld.l 0(r17), r22"), exp0=(0x08 << 32) | 0x08070605),
    ])

    # =========================================================================
    # 11. behav.smc — Self-Modifying Code + flush
    # =========================================================================
    sb.add_thunk("thk_i860_smc", [
        "\tmov\tr1, r24",
        "\tld.l\t40(r16), r17",         # scratch
        "\tld32\tr18, 0x94130055",      # adds 0x0055, r0, r19
        "\tst.l\tr18, 192(r17)",
        "\tld32\tr18, 0x40000800",      # bri r1
        "\tst.l\tr18, 196(r17)",
        "\tld32\tr18, 0xa0000000",      # nop
        "\tst.l\tr18, 200(r17)",
        "\tflush\t192(r17)",
        "\taddu\t192, r17, r20",
        "\tcalli\tr20", "\tnop",        # warm I-cache with 0x55
        "\tld32\tr18, 0x94131122",      # patch to adds 0x1122, r0, r19
        "\tst.l\tr18, 192(r17)",
        "\tflush\t192(r17)",
        "\tcalli\tr20", "\tnop",        # must return r19 = 0x1122
        "\tst.l\tr19, 24(r16)",
        "\tst.l\tr0, 28(r16)",
        "\tbri\tr24", "\tnop",
    ])
    sb.add_group("behav.smc", CAP_I860_BASE, 0, 0, [
        _case("thk_i860_smc", "behav.smc.0", "i860.behav.smc",
              0x94131122, exp0=0x1122),
    ])

    # =========================================================================
    # 12. trap.core — IT (trap, intovr), DAT (misaligned, DB watchpoint), FT
    # =========================================================================
    trap_cases: list[dict] = []
    sb.add_thunk("thk_trap_sw", [
        "\ttrap\tr0, r0, r0",
        "\tbri\tr1", "\tnop",
    ])
    trap_cases.append(_case("thk_trap_sw", "trap.core.it_trap.0", "i860.behav.traps",
                            _enc("trap r0, r0, r0"), exp0=0x0100, exp_trap=OG_TRAP_OTHER))

    sb.add_thunk("thk_trap_intovr_no", [
        "\tadds\t1, r0, r17",           # no overflow -> EPSR.OF = 0
        "\tintovr",                     # MUST NOT trap!
        "\tadds\t0x5a, r0, r17",
        "\tst.l\tr17, 24(r16)", "\tst.l\tr0, 28(r16)", "\tbri\tr1", "\tnop",
    ])
    sb.add_thunk("thk_trap_intovr_yes", [
        "\tld32\tr17, 0x80000000",
        "\tadds\t1, r0, r18",
        "\tsubs\tr17, r18, r19",        # 0x80000000 - 1 -> signed overflow, EPSR.OF = 1!
        "\tintovr",                     # MUST trap IT (0x0100)!
        "\tbri\tr1", "\tnop",
    ])
    trap_cases.append(_case("thk_trap_intovr_no", "trap.core.intovr_notrap.0", "i860.behav.traps",
                            _enc("intovr"), exp0=0x5a))
    trap_cases.append(_case("thk_trap_intovr_yes", "trap.core.intovr_trap.0", "i860.behav.traps",
                            _enc("intovr"), exp0=0x0100, exp_trap=OG_TRAP_ARITH))

    sb.add_thunk("thk_trap_misalign", [
        "\tld.l\t40(r16), r17",
        "\taddu\t1, r17, r17",
        "\tld.l\t0(r17), r18",          # unaligned 32-bit load -> PSR.DAT (0x0800)
        "\tbri\tr1", "\tnop",
    ])
    trap_cases.append(_case("thk_trap_misalign", "trap.core.dat_misalign.0", "i860.inst.loadstore",
                            _enc("ld.l 0(r17), r18"), exp0=0x0800, exp_trap=OG_TRAP_UNALIGN))

    sb.add_thunk("thk_trap_db_watch", [
        "\tld.l\t40(r16), r17",
        "\taddu\t256, r17, r17",
        "\tst.c\tr17, db", "\tnop",     # set DB watchpoint address
        "\tld.c\tpsr, r18",
        "\tor\t1, r18, r18",            # PSR.BR = 1 (Break Read)
        "\tst.c\tr18, psr", "\tnop",
        "\tld.l\t0(r17), r19",          # MUST raise PSR.DAT (0x0800)!
        "\tbri\tr1", "\tnop",
    ])
    trap_cases.append(_case("thk_trap_db_watch", "trap.core.dat_db_watch.0", "i860.behav.traps",
                            _enc("st.c r17, db"), exp0=0x0800, exp_trap=OG_TRAP_UNALIGN))

    # FP trap: enable FSR.FTE (bit 5 = 0x20) and feed NaN -> Source Exception -> PSR.FT (0x1000)!
    sb.add_thunk("thk_trap_fp_se", [
        "\tadds\t0x20, r0, r17",        # FSR.FTE = 1 (enable FP traps)
        "\tst.c\tr17, fsr", "\tnop",
        "\tfld.d\t0(r16), f2",          # qNaN -> source exception!
        "\tfadd.dd\tf2, f2, f4",        # MUST raise PSR.FT (0x1000)!
        "\tbri\tr1", "\tnop",
    ])
    trap_cases.append(_case("thk_trap_fp_se", "trap.core.fp_trap.0", "i860.inst.fp_scalar",
                            _enc("fadd.dd f2, f2, f4"), in0=0x7ff8000000000000,
                            exp0=0x1000, exp_trap=OG_TRAP_ARITH))
    sb.add_group("trap.core", CAP_I860_BASE | CAP_I860_FPU | CAP_I860_TRAPS, 0, 0, trap_cases)

    cov = load_coverage("i860")
    cov_counts = compute_counts(cov)
    asm = sb.emit_asm(cov_counts)
    manifest = {
        "arch": "i860",
        "specs": sorted(sb.all_specs),
        "ids": sorted(sb.all_ids),
    }
    return asm, manifest
