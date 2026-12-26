#!/usr/bin/env python3
"""
Emulator runner & log checker for opcode-gym (MIT License).

Runs built standalone and user-mode images in gxemul and/or QEMU, displays
the target verdict, and exits non-zero if any expected-clean target fails.

Usage:
  python3 tools/run.py <alpha|m88k|all> [--gxemul ../gxemul/gxemul] [--qemu qemu-alpha]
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
    except subprocess.TimeoutExpired:
        print("TIMEOUT")
        return False, ""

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


def run_m88k(gxemul: str, check_88110: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "m88k")
    failures = 0
    if not os.path.exists(gxemul):
        print(f"(gxemul not found at {gxemul}, skipping)")
        return 0
    for label, extra_args, elf, required in [
        ("gxemul testm88k (MC88100 + traps)", ["-E", "testm88k", "-C", "88100"], "opcode-gym-m88k-gxemul.elf", True),
        ("gxemul mvme187 (MVME BUG + traps)", ["-E", "mvme88k", "-e", "mvme187"], "opcode-gym-m88k-mvme.elf", True),
        ("gxemul testm88k (MC88110) [known missing 88110 mulu.d/muls in gxemul]",
         ["-E", "testm88k", "-C", "88110"], "opcode-gym-m88k-gxemul.elf", check_88110),
    ]:
        ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
        if required and not ok:
            failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["alpha", "m88k", "all"])
    ap.add_argument("--gxemul", default=os.path.join(REPO_ROOT, "..", "gxemul", "gxemul"))
    ap.add_argument("--qemu", default=shutil.which("qemu-alpha") or "")
    ap.add_argument("--check-qemu", action="store_true")
    ap.add_argument("--check-88110", action="store_true")
    args = ap.parse_args()

    failures = 0
    if args.arch in ("alpha", "all"):
        failures += run_alpha(args.gxemul, args.qemu, args.check_qemu)
    if args.arch in ("m88k", "all"):
        failures += run_m88k(args.gxemul, args.check_88110)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
