#!/usr/bin/env python3
"""
Emulator runner & log checker for opcode-gym (MIT License).

Runs built standalone and user-mode images in gxemul and/or QEMU, displays
the target verdict, and exits non-zero if any expected-clean target fails.

Usage:
  python3 tools/run.py alpha [--gxemul ../gxemul/gxemul] [--qemu qemu-alpha]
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
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        out = p.stdout.decode("latin-1")
    except subprocess.TimeoutExpired:
        print("TIMEOUT")
        return False, ""

    # Filter out noisy emulator banners while keeping @-lines, PASS/FAIL/SKIP
    interesting = [
        l for l in out.splitlines()
        if l.startswith(("@", "PASS ", "FAIL ", "SKIP "))
    ]
    for l in interesting:
        print("  " + l)
    if not interesting:
        for l in out.splitlines()[-12:]:
            print("  [raw] " + l)
    ok = any(l.startswith("@VERDICT PASS") for l in interesting)
    return ok, out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["alpha"])
    ap.add_argument("--gxemul", default=os.path.join(REPO_ROOT, "..", "gxemul", "gxemul"))
    ap.add_argument("--qemu", default=shutil.which("qemu-alpha") or "")
    ap.add_argument("--check-qemu", action="store_true", help="fail exit code if QEMU fails (QEMU has known VAX/underflow diffs)")
    args = ap.parse_args()

    bdir = os.path.join(REPO_ROOT, "build", args.arch)
    failures = 0

    if args.arch == "alpha":
        if os.path.exists(args.gxemul):
            for label, mach, cpu, elf in [
                ("gxemul testalpha (21064 EV4)", "testalpha", "21064", "opcode-gym-alpha-gxemul.elf"),
                ("gxemul testalpha (21164 EV5)", "testalpha", "21164", "opcode-gym-alpha-gxemul.elf"),
                ("gxemul testalphapal (21064 EV4 + traps)", "testalphapal", "21064", "opcode-gym-alpha-gxemul-pal.elf"),
            ]:
                ok, _ = run_cmd(label, [args.gxemul, "-q", "-E", mach, "-C", cpu, os.path.join(bdir, elf)])
                if not ok:
                    failures += 1
        else:
            print(f"(gxemul not found at {args.gxemul}, skipping)")

        if args.qemu and shutil.which(args.qemu):
            ok_q, _ = run_cmd(
                "qemu-alpha (-cpu ev4-alpha-cpu) [cross-check]",
                [args.qemu, "-cpu", "ev4-alpha-cpu", os.path.join(bdir, "opcode-gym-alpha-linux.elf")],
            )
            if args.check_qemu and not ok_q:
                failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
