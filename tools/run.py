#!/usr/bin/env python3
"""
Emulator runner & log checker for opcode-gym (MIT License).

Runs built standalone and user-mode images in gxemul and/or QEMU, displays
the target verdict, and exits non-zero if any expected-clean target fails.

Usage:
  python3 tools/run.py <alpha|m88k|mips|mipsel|ppc|all> [--gxemul ../gxemul/gxemul]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cmd(label: str, cmd: list[str], timeout: int = 60) -> tuple[bool, str]:
    print(f"\n=== {label} ===")
    print("$ " + " ".join(cmd))
    try:
        p = subprocess.run(
            cmd,
            input=b"quit\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        out = p.stdout.decode("latin-1")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("latin-1")
        out += "\n[stopped at timeout / debugger prompt]\n"

    interesting = [
        l.rstrip("\r") for l in out.splitlines()
        if l.startswith(("@", "PASS ", "FAIL ", "SKIP "))
    ]
    for l in interesting:
        print("  " + l)
    if not interesting:
        for l in out.splitlines()[-12:]:
            print("  [raw] " + l)
    ok = any(l.startswith("@VERDICT PASS") for l in interesting)
    return ok, out


def run_alpha(gxemul: str, qemu: str, check_qemu: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "alpha")
    failures = 0
    if os.path.exists(gxemul):
        for label, extra_args, elf in [
            ("gxemul testalpha (21064 EV4)", ["-E", "testalpha", "-C", "21064"], "opcode-gym-alpha-gxemul.elf"),
            ("gxemul testalpha (21164 EV5)", ["-E", "testalpha", "-C", "21164"], "opcode-gym-alpha-gxemul.elf"),
            ("gxemul testalphapal (21064 EV4 + traps)", ["-E", "testalphapal", "-C", "21064"], "opcode-gym-alpha-gxemul-pal.elf"),
            ("gxemul eb164 (SRM PROM runtime)", ["-E", "alpha", "-e", "eb164"], "opcode-gym-alpha-srm.elf"),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
            if not ok:
                failures += 1
    else:
        print(f"(gxemul not found at {gxemul}, skipping)")

    if qemu and shutil.which(qemu):
        ok_q, _ = run_cmd(
            "qemu-alpha (-cpu ev4-alpha-cpu) [cross-check]",
            [qemu, "-cpu", "ev4-alpha-cpu", os.path.join(bdir, "opcode-gym-alpha-linux.elf")],
        )
        if check_qemu and not ok_q:
            failures += 1
    return failures


def run_m88k(gxemul: str, check_known: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "m88k")
    failures = 0
    if not os.path.exists(gxemul):
        print(f"(gxemul not found at {gxemul}, skipping)")
        return 0
    for label, extra_args, elf, required in [
        ("gxemul testm88k (MC88100 + traps)", ["-E", "testm88k", "-C", "88100"], "opcode-gym-m88k-gxemul.elf", True),
        ("gxemul mvme187 (MVME BUG + traps)", ["-E", "mvme88k", "-e", "mvme187"], "opcode-gym-m88k-mvme.elf", True),
        ("gxemul testm88k (MC88110) [known missing 88110 mulu.d/muls/divu.d in gxemul]",
         ["-E", "testm88k", "-C", "88110"], "opcode-gym-m88k-gxemul.elf", check_known),
    ]:
        ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
        if required and not ok:
            failures += 1
    return failures


def run_mips(gxemul: str, big_endian: bool, check_known: bool) -> int:
    arch_tag = "mips" if big_endian else "mipsel"
    bdir = os.path.join(REPO_ROOT, "build", arch_tag)
    failures = 0

    if not big_endian and os.path.exists(gxemul):
        ok, _ = run_cmd(
            "gxemul DECstation 3100 (R2000 LE ECOFF via KN01 PROM)",
            [gxemul, "-q", "-E", "dec", "-e", "3100", os.path.join(bdir, "opcode-gym-mipsel-dec-prom.ecoff")],
        )
        if not ok:
            failures += 1

    if big_endian and os.path.exists(gxemul):
        for label, cpu, tmo in [
            ("gxemul testmips (R3000 BE + traps) [known gxemul reserved opcode 0x0e debugger drop]", "R3000", 10),
            ("gxemul testmips (R4400 BE + MIPS II/III + traps) [known gxemul teqi isa<32, trunc.w.d, missing round.w.d]", "R4400", 6),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q", "-E", "testmips", "-C", cpu, os.path.join(bdir, "opcode-gym-mips-gxemul.elf")], timeout=tmo)
            if check_known and not ok:
                failures += 1

    qbin = shutil.which(f"qemu-{arch_tag}")
    if qbin:
        ok, _ = run_cmd(
            f"qemu-{arch_tag} (Linux O32 user-mode)",
            [qbin, os.path.join(bdir, f"opcode-gym-{arch_tag}-linux.elf")],
        )
        if not ok:
            failures += 1
    else:
        print(f"(qemu-{arch_tag} not found, skipping)")
    return failures


def run_ppc(gxemul: str, check_known: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "ppc")
    failures = 0

    qbin = shutil.which("qemu-ppc")
    if qbin:
        ok, _ = run_cmd(
            "qemu-ppc (Linux 32-bit BE user-mode)",
            [qbin, os.path.join(bdir, "opcode-gym-ppc-linux.elf")],
        )
        if not ok:
            failures += 1
    else:
        print("(qemu-ppc not found, skipping)")

    if os.path.exists(gxemul):
        for label, extra_args, elf in [
            ("gxemul macppc g4 (OpenFirmware runtime) [known gxemul PPC shift>=32 & fcmpu NaN bugs]",
             ["-E", "macppc", "-e", "g4"], "opcode-gym-ppc-ofw.elf"),
            ("gxemul testppc (PPC750 + sc trap) [known gxemul PPC shift>=32, fcmpu NaN, missing tw]",
             ["-E", "testppc", "-C", "PPC750"], "opcode-gym-ppc-gxemul.elf"),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
            if check_known and not ok:
                failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["alpha", "m88k", "mips", "mipsel", "ppc", "all"])
    ap.add_argument("--gxemul", default=os.path.join(REPO_ROOT, "..", "gxemul", "gxemul"))
    ap.add_argument("--qemu", default=shutil.which("qemu-alpha") or "")
    ap.add_argument("--check-qemu", action="store_true")
    ap.add_argument("--check-gxemul-known", action="store_true")
    args = ap.parse_args()

    failures = 0
    if args.arch in ("alpha", "all"):
        failures += run_alpha(args.gxemul, args.qemu, args.check_qemu)
    if args.arch in ("m88k", "all"):
        failures += run_m88k(args.gxemul, args.check_gxemul_known)
    if args.arch in ("mips", "all"):
        failures += run_mips(args.gxemul, big_endian=True, check_known=args.check_gxemul_known)
    if args.arch in ("mipsel", "all"):
        failures += run_mips(args.gxemul, big_endian=False, check_known=args.check_gxemul_known)
    if args.arch in ("ppc", "all"):
        failures += run_ppc(args.gxemul, args.check_gxemul_known)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
