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
import struct
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _print_interesting(out: str) -> bool:
    interesting = [
        l.rstrip("\r") for l in out.splitlines()
        if l.startswith(("@", "PASS ", "FAIL ", "SKIP "))
    ]
    for l in interesting:
        print("  " + l)
    if not interesting:
        for l in out.splitlines()[-12:]:
            print("  [raw] " + l)
    return any(l.startswith("@VERDICT PASS") for l in interesting)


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

    return _print_interesting(out), out


def run_lemu_serial(label: str, cmd: list[str], timeout: float = 15.0) -> tuple[bool, str]:
    """Run a QEMU/LEMU system target with `-serial file:...`, stopping once @COVERAGE appears."""
    with tempfile.NamedTemporaryFile(prefix="og-lemu-", suffix=".log", delete=False) as tf:
        serial_path = tf.name
    full_cmd = cmd + ["-serial", f"file:{serial_path}"]
    print(f"\n=== {label} ===")
    print("$ " + " ".join(full_cmd))
    proc = subprocess.Popen(full_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = ""
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if os.path.exists(serial_path):
                with open(serial_path, "r", encoding="latin-1", errors="replace") as f:
                    out = f.read()
                if "@COVERAGE " in out:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if os.path.exists(serial_path):
            with open(serial_path, "r", encoding="latin-1", errors="replace") as f:
                out = f.read()
            os.remove(serial_path)
    return _print_interesting(out), out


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
        ("gxemul testm88k (MC88110 + traps)", ["-E", "testm88k", "-C", "88110"], "opcode-gym-m88k-gxemul.elf", True),
    ]:
        ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
        if required and not ok:
            failures += 1
    return failures


def run_mips(gxemul: str, lemu_dir: str, big_endian: bool, check_known: bool) -> int:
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
        for label, cpu in [
            ("gxemul testmips (R3000 BE + traps)", "R3000"),
            ("gxemul testmips (R4400 BE + MIPS II/III + traps)", "R4400"),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q", "-E", "testmips", "-C", cpu, os.path.join(bdir, "opcode-gym-mips-gxemul.elf")])
            if not ok:
                failures += 1

    lbin = os.path.join(lemu_dir, "qemu-system-mips64" if big_endian else "qemu-system-mips64el")
    if os.path.exists(lbin):
        end_tag = "BE" if big_endian else "LE"
        for label, cpu, elf in [
            (f"lemu malta (R4000 {end_tag} + MIPS II/III + traps)", "R4000", f"opcode-gym-{arch_tag}-malta64.elf"),
            (f"lemu malta (24Kf MIPS32 {end_tag} + traps)", "24Kf", f"opcode-gym-{arch_tag}-malta32.elf"),
        ]:
            ok, _ = run_lemu_serial(
                label,
                [lbin, "-M", "malta", "-cpu", cpu, "-display", "none", "-vga", "none",
                 "-monitor", "none", "-kernel", os.path.join(bdir, elf)],
            )
            if not ok:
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


def _ensure_prep_jump_rom(bdir: str) -> str:
    rom_path = os.path.join(bdir, "prep-jump.rom")
    rom = bytearray(1024 * 1024)
    # At reset vector 0xfff00100 (+0x100): lis r3, 1; mtctr r3; bctr -> 0x00010000
    struct.pack_into(">III", rom, 0x100, 0x3c600001, 0x7c6903a6, 0x4e800420)
    with open(rom_path, "wb") as f:
        f.write(rom)
    return rom_path


def _unexpected_fails(out: str, known_ids: set[str]) -> list[str]:
    bad: list[str] = []
    for line in out.splitlines():
        if line.startswith("@FAIL "):
            cid = ""
            for tok in line.split():
                if tok.startswith("id="):
                    cid = tok[3:]
                    break
            if cid not in known_ids:
                bad.append(cid or line)
    if "@VERDICT " not in out:
        bad.append("<no @VERDICT>")
    return bad


def run_ppc(gxemul: str, lemu_dir: str, check_qemu: bool, check_known: bool) -> int:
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

    lbin = os.path.join(lemu_dir, "qemu-system-ppc")
    lbios = os.path.join(os.path.dirname(lemu_dir), "pc-bios")
    if os.path.exists(lbin):
        rom_path = _ensure_prep_jump_rom(bdir)
        prep_elf = os.path.join(bdir, "opcode-gym-ppc-prep.elf")
        for label, cpu, known_lemu in [
            ("lemu 40p (PPC601 + POWER-bridge + traps) [3 known lemu/QEMU 601 bugs]", "601",
             {"int.ppc601.clcs.0", "int.ppc601.rtc_dec.0", "trap.trace.se.601"}),
            ("lemu 40p (PPC750 + traps) [1 known lemu/QEMU fres(+0) bug]", "750",
             {"fp.opt_gfx.fres.zero"}),
        ]:
            ok, out = run_lemu_serial(
                label,
                [lbin, "-M", "40p", "-cpu", cpu, "-bios", rom_path,
                 "-device", f"loader,file={prep_elf}",
                 "-display", "none", "-vga", "none", "-monitor", "none"],
            )
            if check_qemu:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, known_lemu):
                failures += 1
        if os.path.isdir(lbios):
            ok, out = run_lemu_serial(
                "lemu mac99 (G4 MPC7400, OpenBIOS OFW) [1 known lemu/QEMU fres(+0) bug]",
                [lbin, "-L", lbios, "-M", "mac99", "-nographic", "-monitor", "none",
                 "-kernel", os.path.join(bdir, "opcode-gym-ppc-ofw.bin")],
            )
            if check_qemu:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, {"fp.opt_gfx.fres.zero"}):
                failures += 1

    if os.path.exists(gxemul):
        for label, extra_args, elf in [
            ("gxemul macppc g4 (OpenFirmware runtime) [known gxemul X.25/X.26]",
             ["-E", "macppc", "-e", "g4"], "opcode-gym-ppc-ofw.elf"),
            ("gxemul testppc (PPC750 + traps) [known gxemul X.25/X.26]",
             ["-E", "testppc", "-C", "PPC750"], "opcode-gym-ppc-gxemul.elf"),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)], timeout=6)
            if check_known and not ok:
                failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["alpha", "m88k", "mips", "mipsel", "ppc", "all"])
    ap.add_argument("--gxemul", default=os.path.join(REPO_ROOT, "..", "gxemul", "gxemul"))
    ap.add_argument("--lemu", default=os.path.join(REPO_ROOT, "..", "lemu", "build-sys"))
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
        failures += run_mips(args.gxemul, args.lemu, big_endian=True, check_known=args.check_gxemul_known)
    if args.arch in ("mipsel", "all"):
        failures += run_mips(args.gxemul, args.lemu, big_endian=False, check_known=args.check_gxemul_known)
    if args.arch in ("ppc", "all"):
        failures += run_ppc(args.gxemul, args.lemu, args.check_qemu, args.check_gxemul_known)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
