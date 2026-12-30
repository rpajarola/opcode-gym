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
import json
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
            # Note: eb164 default 21164a advertises BWX in AMASK=0x1fe but aborts on opcode 0x1c (sextb); use -C 21164.
            ("gxemul eb164 (21164 EV5 SRM PROM runtime)", ["-E", "alpha", "-e", "eb164", "-C", "21164"], "opcode-gym-alpha-srm.elf"),
        ]:
            ok, _ = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
            if not ok:
                failures += 1
    else:
        print(f"(gxemul not found at {gxemul}, skipping)")

    if qemu and shutil.which(qemu):
        for label, cpu_arg in [
            ("qemu-alpha (-cpu ev4-alpha-cpu) [cross-check]", "ev4-alpha-cpu"),
            ("qemu-alpha (-cpu ev67-alpha-cpu, BWX+FIX+CIX+MVI) [cross-check]", "ev67-alpha-cpu"),
        ]:
            ok_q, _ = run_cmd(
                label,
                [qemu, "-cpu", cpu_arg, os.path.join(bdir, "opcode-gym-alpha-linux.elf")],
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
    # Known genuine gxemul MC88100 leak: MULU.D and MULS (MC88110-only) execute on 88100 instead of trapping vec 5
    gx_88100_known = {"guard.no_88110.mulu_d", "guard.no_88110.muls"}
    for label, extra_args, elf, known, req_c, forb_c in [
        ("gxemul testm88k (MC88100 + traps)", ["-E", "testm88k", "-C", "88100"], "opcode-gym-m88k-gxemul.elf", gx_88100_known, 0x83, 0x04),
        ("gxemul mvme187 (MVME BUG + traps)", ["-E", "mvme88k", "-e", "mvme187"], "opcode-gym-m88k-mvme.elf", gx_88100_known, 0x83, 0x04),
        ("gxemul testm88k (MC88110 + traps)", ["-E", "testm88k", "-C", "88110"], "opcode-gym-m88k-gxemul.elf", set(), 0x87, 0x00),
    ]:
        ok, out = run_cmd(label, [gxemul, "-q"] + extra_args + [os.path.join(bdir, elf)])
        if not _check_target_caps(out, req_caps=req_c, forbid_caps=forb_c, check_strict=check_known):
            failures += 1
        if check_known:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, known):
            failures += 1
    return failures


def run_mips(gxemul: str, lemu_dir: str, big_endian: bool, check_known: bool) -> int:
    arch_tag = "mips" if big_endian else "mipsel"
    bdir = os.path.join(REPO_ROOT, "build", arch_tag)
    failures = 0

    # Known genuine gxemul R2000/R3000 inaccuracy: load-delay slot is interlocked instead of exposing old value
    gx_r3k_known = {"behav.r3000_load_delay.0"}

    if not big_endian and os.path.exists(gxemul):
        ok, out = run_cmd(
            "gxemul DECstation 3100 (R2000 LE ECOFF via KN01 PROM)",
            [gxemul, "-q", "-E", "dec", "-e", "3100", os.path.join(bdir, "opcode-gym-mipsel-dec-prom.ecoff")],
        )
        if check_known:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, gx_r3k_known):
            failures += 1

    if big_endian and os.path.exists(gxemul):
        for label, cpu, known in [
            ("gxemul testmips (R3000 BE + traps)", "R3000", gx_r3k_known),
            ("gxemul testmips (R4400 BE + MIPS II/III + traps)", "R4400", set()),
        ]:
            ok, out = run_cmd(label, [gxemul, "-q", "-E", "testmips", "-C", cpu, os.path.join(bdir, "opcode-gym-mips-gxemul.elf")])
            if check_known:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, known):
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


def _parse_target_caps(out: str) -> tuple[str, int | None]:
    for line in out.splitlines():
        if line.startswith("@TARGET "):
            cpu = ""
            caps = None
            for tok in line.split():
                if tok.startswith("cpu="):
                    cpu = tok[4:]
                elif tok.startswith("caps="):
                    caps = int(tok[5:], 0)
            return cpu, caps
    return "", None


def _check_target_caps(
    out: str,
    req_caps: int = 0,
    forbid_caps: int = 0,
    known_leak_caps: int = 0,
    known_missing_caps: int = 0,
    check_strict: bool = False,
) -> bool:
    """Verify @TARGET caps match the launched CPU model (catches leaked future-gen instructions!)."""
    cpu, caps = _parse_target_caps(out)
    if caps is None:
        return True
    leaked = caps & forbid_caps
    missing = req_caps & ~caps
    if leaked:
        tag = "known leak" if (leaked & ~known_leak_caps) == 0 else "UNEXPECTED LEAK"
        print(f"  [CAPS {tag}] cpu={cpu} caps=0x{caps:x} leaked forbidden bits=0x{leaked:x}")
    if missing:
        tag = "known gap" if (missing & ~known_missing_caps) == 0 else "UNEXPECTED MISSING"
        print(f"  [CAPS {tag}] cpu={cpu} caps=0x{caps:x} missing expected bits=0x{missing:x}")
    if check_strict:
        return leaked == 0 and missing == 0
    return (leaked & ~known_leak_caps) == 0 and (missing & ~known_missing_caps) == 0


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
            ("lemu 40p (PPC601 + POWER-bridge + traps) [known lemu/QEMU 601/stwcx bugs]", "601",
             {"int.ppc601.clcs.0", "int.ppc601.rtc_dec.0", "trap.trace.se.601", "behav.unalign.stwcx"}),
            ("lemu 40p (PPC750 + traps) [known lemu/QEMU fres/stwcx bugs]", "750",
             {"fp.opt_gfx.fres.zero", "behav.unalign.stwcx"}),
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


def _run_mame_ns32k(
    mame_bin: str,
    label: str,
    driver: str,
    bin_path: str,
    load_addr: int,
    board_hint: int,
    mod_hint: int = 0,
    timeout: int = 20,
) -> tuple[bool, str]:
    """Run PIC NS32k binary on headless MAME (db32016, ceres1, or pc532) with dummy EPROMs."""
    tmp = tempfile.mkdtemp(prefix=f"og-mame-{driver}-")
    try:
        romdir = os.path.join(tmp, driver)
        os.makedirs(romdir, exist_ok=True)
        if driver == "db32016":
            # Two 16 KB byte-interleaved EPROMs filled with `br *+0` (0xea 0x00)
            for fname in ("007346__0025.u18", "007346__0018.u15"):
                with open(os.path.join(romdir, fname), "wb") as f:
                    f.write(b"\xea\x00" * 8192)
        elif driver == "ceres1":
            # 32 KB EPROM across 4 byte-interleaved 8 KB chips at 0x00000000.
            # Place a 16-byte Module Table entry at 0x0020 pointing SB/PB to 0x00e00000!
            rom32k = bytearray(b"\xea\x00" * 16384)
            struct.pack_into("<IIII", rom32k, 0x20, load_addr, 0, load_addr, 0)
            chips = (
                "by0_u44__30_6_89.u44",
                "by1_u43__30_6_89.u43",
                "by2_u42__30_6_89.u42",
                "by3_u41__30_6_89.u41",
            )
            for idx, fname in enumerate(chips):
                with open(os.path.join(romdir, fname), "wb") as f:
                    f.write(bytes(rom32k[idx::4]))
        elif driver == "pc532":
            # 32 KB EPROM: `jump @0x10000008` clears PC532 boot-ROM overlay,
            # then loops on `br *+0` at 0x10000008 until Lua loads RAM at 0x8000!
            rom32k = bytearray(b"\xea\x00" * 16384)
            rom32k[0:8] = bytes([0x7f, 0xaa, 0xd0, 0x00, 0x00, 0x08, 0xa2, 0xa2])
            with open(os.path.join(romdir, "911105_9600.u44"), "wb") as f:
                f.write(rom32k)
        else:
            raise ValueError(f"unknown MAME NS32k driver: {driver}")

        log_path = os.path.join(tmp, "console.log")
        lua_path = os.path.join(tmp, "run.lua")
        unmap_pc532 = (
            "if cpu.state['FSR'].value ~= 0 then outf:write('__RETRY_FSR__\\n'); outf:close(); manager.machine:exit(); return end\n    "
            "for off = 0, 0x1f do mem:write_u8(0xfffffe00 + off, 0) end\n"
            if driver == "pc532"
            else ""
        )
        lua_src = f"""
local loaded = false
local printed = 0
local outf = io.open({log_path!r}, "wb")
local base = {load_addr:#x}
emu.register_frame_done(function()
  local cpu = manager.machine.devices[":cpu"]
  local mem = cpu.spaces["program"]
  if not loaded then
    loaded = true
    {unmap_pc532}
    local f = assert(io.open({bin_path!r}, "rb"))
    local data = f:read("*a")
    f:close()
    for i = 1, #data do
      mem:write_u8(base + i - 1, string.byte(data, i))
    end
    mem:write_u32(base + 0x10, 0)
    mem:write_u32(base + 0x14, 0)
    mem:write_u32(base + 0x18, {mod_hint:#x})
    mem:write_u32(base + 0x1c, {board_hint})
    cpu.state["PC"].value = base
    return
  end
  local con_ptr = mem:read_u32(base + 0x10)
  local len_word = mem:read_u32(base + 0x14)
  local n = len_word & 0x7fffffff
  if con_ptr ~= 0 and n > printed then
    for i = printed, n - 1 do
      outf:write(string.char(mem:read_u8(con_ptr + i)))
    end
    outf:flush()
    printed = n
  end
  if (len_word & 0x80000000) ~= 0 then
    outf:flush()
    outf:close()
    manager.machine:exit()
  end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua_src)

        cmd = [
            mame_bin, driver,
            "-rompath", tmp,
            "-video", "none",
            "-sound", "none",
            "-nothrottle",
            "-skip_gameinfo",
            "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        out = ""
        for _attempt in range(10):
            if os.path.exists(log_path):
                os.remove(log_path)
            try:
                subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=timeout + 5,
                )
            except subprocess.TimeoutExpired:
                pass
            if os.path.exists(log_path):
                with open(log_path, "r", encoding="latin-1", errors="replace") as f:
                    out = f.read()
            if "__RETRY_FSR__" not in out:
                break
        return _print_interesting(out), out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_ns32k(mame_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "ns32k")
    bin_path = os.path.join(bdir, "opcode-gym-ns32k-mame.bin")
    if not mame_bin or not os.path.exists(mame_bin):
        print("(mame not found, skipping ns32k)")
        return 0
    failures = 0
    known_081 = {"fp.ieee.cmp.eq"}
    known_532 = {
        "fp.ieee.cmp.eq",
        "fp.ns32381.dot.l",
        "fp.ns32381.poly.l",
        "fp.ns32381.logb_scalb.logbl",
        "fp.ns32381.logb_scalb.scalbl",
        "cpu.ns32532.ovf.add",
        "cpu.ns32532.ovf.neg",
        "cpu.ns32532.cinv.all",
    }
    for label, driver, load_addr, bhint, mhint, known in [
        ("mame db32016 (NS32016 + NS32081 FPU + traps) [1 known MAME v0.264 CMPf bug]",
         "db32016", 0x00008000, 1, 0, known_081),
        ("mame ceres1 (NS32032 + NS32081 FPU + traps) [1 known MAME v0.264 CMPf bug]",
         "ceres1",  0x00e00000, 2, 0x0020, known_081),
        ("mame pc532 (NS32532 + NS32381 FPU + traps) [8 known MAME v0.264 NS32532/32381 gaps]",
         "pc532",   0x00008000, 3, 0, known_532),
    ]:
        ok, out = _run_mame_ns32k(mame_bin, label, driver, bin_path, load_addr, bhint, mhint)
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, known):
            failures += 1
    return failures


def _x86_reset_rom(size: int) -> bytes:
    """Dummy ROM with universal 8086/8088/186/V30/80286 reset trampoline to 1000:0000."""
    # At size-48 (F000:FFD0): cli; xor ax,ax; mov ds,ax; .w: cmp word [0x500], 0x55aa; jne .w; jmp 0x1000:0x0000
    tramp = bytes([
        0xfa, 0x31, 0xc0, 0x8e, 0xd8,
        0x81, 0x3e, 0x00, 0x05, 0xaa, 0x55,
        0x75, 0xf8,
        0xea, 0x00, 0x00, 0x00, 0x10,
    ])
    b = bytearray(b"\x90" * size)
    b[size - 48:size - 48 + len(tramp)] = tramp
    # At size-16 (FFFF:0000 / F000:FFF0): jmp far 0xF000:0xFFD0
    b[size - 16:size - 11] = bytes([0xea, 0xd0, 0xff, 0x00, 0xf0])
    return bytes(b)


def _run_mame_x86_16(
    mame_bin: str,
    label: str,
    driver: str,
    bin_path: str,
    board_hint: int,
    timeout: int = 25,
) -> tuple[bool, str]:
    """Run split-segment x86_16 binary on headless MAME (8088, 8086+8087, 80186, V30, 80286)."""
    tmp = tempfile.mkdtemp(prefix=f"og-mame-{driver}-")
    try:
        romdir = os.path.join(tmp, driver)
        os.makedirs(romdir, exist_ok=True)
        extra_args: list[str] = []
        direct_cs_jump = False

        if driver == "ibm5150":
            for fn in ("5000019.u29", "5000021.u30", "5000022.u31", "5000023.u32"):
                open(os.path.join(romdir, fn), "wb").write(b"\x90" * 8192)
            open(os.path.join(romdir, "1501476.u33"), "wb").write(_x86_reset_rom(8192))
            open(os.path.join(romdir, "5788005.u33"), "wb").write(b"\x00" * 8192)
            extra_args = ["-bios", "rev3", "-isa1", "", "-isa2", "", "-isa3", "", "-isa4", "", "-isa5", "", "-kbd", ""]
        elif driver == "m24":
            rom16 = _x86_reset_rom(16384)
            open(os.path.join(romdir, "olivetti_m24_version_1.43_low.bin"), "wb").write(rom16[0::2])
            open(os.path.join(romdir, "olivetti_m24_version_1.43_high.bin"), "wb").write(rom16[1::2])
            open(os.path.join(romdir, "pdbd.tms2516.kbdmcu_replacement_board.10u"), "wb").write(b"\x00" * 2048)
            open(os.path.join(romdir, "m24 graphics board go380 258 pqbq.bin"), "wb").write(b"\x00" * 4096)
            open(os.path.join(romdir, "m24 graphics board go380 gi 9433-0088.bin"), "wb").write(b"\x00" * 4096)
            open(os.path.join(romdir, "m24_8049_int.bin"), "wb").write(b"\x00" * 2048)
            open(os.path.join(romdir, "m24apb.bin"), "wb").write(b"\x00" * 16384)
            extra_args = ["-bios", "v1.43", "-isa1", "", "-isa2", "", "-isa3", ""]
        elif driver == "clxvme186":
            open(os.path.join(romdir, "clxu37.bin"), "wb").write(b"\xeb\xfe" * 8192)
            open(os.path.join(romdir, "clxu53.bin"), "wb").write(b"\xeb\xfe" * 16384)
            direct_cs_jump = True
        elif driver == "comdesk":
            open(os.path.join(romdir, "compaq_bios_revision_j_106265-002.bin"), "wb").write(_x86_reset_rom(8192))
            open(os.path.join(romdir, "5788005.u33"), "wb").write(b"\x00" * 8192)
            extra_args = ["-isa1", "", "-isa2", "", "-isa3", "", "-isa4", "", "-kbd", ""]
        elif driver == "at":
            open(os.path.join(romdir, "amic206.bin"), "wb").write(_x86_reset_rom(65536))
            open(os.path.join(romdir, "1503033.bin"), "wb").write(b"\x00" * 2048)
            extra_args = ["-bios", "ami206", "-isa1", "", "-isa2", "", "-isa3", "", "-isa4", "", "-kbd", ""]
        else:
            raise ValueError(f"unknown MAME x86_16 driver: {driver}")

        log_path = os.path.join(tmp, "console.log")
        lua_path = os.path.join(tmp, "run.lua")
        boot_trigger = (
            'cpu.state["CS"].value = 0x1000; cpu.state["IP"].value = 0'
            if direct_cs_jump
            else 'mem:write_u16(0x0500, 0x55aa)'
        )
        lua_src = f"""
local loaded = false
local printed = 0
local outf = io.open({log_path!r}, "wb")
emu.register_frame_done(function()
  local cpu = manager.machine.devices[":maincpu"]
  local mem = cpu.spaces["program"]
  if not loaded then
    loaded = true
    local f = assert(io.open({bin_path!r}, "rb"))
    local data = f:read("*a")
    f:close()
    -- Bytes 0..65535 -> CS at phys 0x10000; bytes 65536.. -> DS at phys 0x20000
    for i = 1, 65536 do
      mem:write_u8(0x10000 + i - 1, string.byte(data, i))
    end
    for i = 65537, #data do
      mem:write_u8(0x20000 + (i - 65537), string.byte(data, i))
    end
    mem:write_u16(0x20000, 0)
    mem:write_u16(0x20002, 0)
    mem:write_u16(0x20004, 0)
    mem:write_u16(0x20006, {board_hint})
    {boot_trigger}
    return
  end
  local con_ptr = mem:read_u16(0x20000)
  local n = mem:read_u16(0x20002)
  local done = mem:read_u16(0x20004)
  if con_ptr ~= 0 and n > printed then
    for i = printed, n - 1 do
      outf:write(string.char(mem:read_u8(0x20000 + con_ptr + i)))
    end
    outf:flush()
    printed = n
  end
  if done ~= 0 then
    outf:flush()
    outf:close()
    manager.machine:exit()
  end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua_src)

        cmd = [
            mame_bin, driver,
            *extra_args,
            "-rompath", tmp,
            "-video", "none",
            "-sound", "none",
            "-nothrottle",
            "-skip_gameinfo",
            "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            pass
        out = ""
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="latin-1", errors="replace") as f:
                out = f.read()
        return _print_interesting(out), out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_x86_16(mame_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "x86_16")
    bin_path = os.path.join(bdir, "opcode-gym-x86_16-mame.bin")
    if not mame_bin or not os.path.exists(mame_bin):
        print("(mame not found, skipping x86_16)")
        return 0
    # Known genuine MAME v0.264 16-bit x86 CPU bugs (all verified against real x86 silicon):
    # - int.bcd.daa_das.das_hi: DAS checks AL > 0x99 *after* subtracting 6 instead of old_AL > 0x99
    # - int.muldiv.mul_imul.imul8_fit & imul16_neg: IMUL sets CF=OF=1 on negative results that fit in signed 8/16-bit
    # - cpu.186.enter_leave.nested: ENTER (level>=1) subtracts SP-=size *before* pushing display pointers
    # - cpu.186.bound.neg: BOUND compares negative lower bound unsigned (42 < 0xFFF6 -> spurious #BR)
    # - trap.rm.de.idiv_min_m1: IDIV -32768 / -1 does not raise #DE (INT 0)
    # - trap.rm.8086_idiv.min_div1: 8086/8088 IDIV -32768 / 1 does not raise #DE (INT 0)
    # - cpu.286_rm.limits_de.gp_ffff: 80286 Real-Mode word access at offset 0xFFFF does not raise #GP (INT 13)
    # - int.alu.inc_dec_neg.neg_min (NEC V30): MAME nec core fails to set OF=1 on NEG 0x8000
    # - int.bcd.aaa_aas.aas_afin (NEC V30): MAME nec core does AL-=6; AH-=1 without propagating borrow from AL into AH
    # - fp.8087.cmp_ctl.ic_proj_quirk (i8087): MAME i8087 ignores CW.IC=0 projective infinity (always affine like 387+)
    # - fp.8087.env_exc.fnsave_frstor (i8087): MAME i8087 FNSAVE writes 0x0000 for CW/SW/TW header instead of FPU env
    mame_x86_common = {
        "int.bcd.daa_das.das_hi",
        "int.muldiv.mul_imul.imul8_fit",
        "int.muldiv.mul_imul.imul16_neg",
        "trap.rm.de.idiv_min_m1",
    }
    mame_8086_known = mame_x86_common | {"trap.rm.8086_idiv.min_div1"}
    mame_8087_known = mame_8086_known | {
        "fp.8087.cmp_ctl.ic_proj_quirk",
        "fp.8087.env_exc.fnsave_frstor",
    }
    mame_186_known = mame_x86_common | {
        "cpu.186.enter_leave.nested",
        "cpu.186.bound.neg",
        "guard.x86_186_ud.op64_ud",  # MAME i186/i286 fails to raise #UD (INT 6) on 0x64 (FS: only added in 386)
    }
    mame_v30_known = mame_x86_common | {
        "cpu.186.enter_leave.nested",
        "cpu.186.bound.neg",
        "int.alu.inc_dec_neg.neg_min",
        "int.bcd.aaa_aas.aas_afin",
        "guard.x86_necv_d6.xlat_alias",  # MAME nec core runs 0xD6 as Intel SALC (0xFF) instead of NEC XLAT
    }
    mame_286_known = mame_186_known | {"cpu.286_rm.limits_de.gp_ffff"}
    failures = 0
    for label, driver, bhint, known, req_c, forb_c in [
        ("mame ibm5150 (Intel 8088 + traps)",           "ibm5150",   1, mame_8086_known, 0x81, 0x7e),
        ("mame m24 (Intel 8086 + 8087 FPU + traps)",    "m24",       2, mame_8087_known, 0xa1, 0x5e),
        ("mame clxvme186 (Intel 80186 + traps)",        "clxvme186", 3, mame_186_known,  0x83, 0x7c),
        ("mame comdesk (NEC V30 + traps)",              "comdesk",   4, mame_v30_known,  0x87, 0x78),
        ("mame at (Intel 80286 Real + Protected Mode)", "at",        5, mame_286_known,  0x9b, 0x64),
    ]:
        ok, out = _run_mame_x86_16(mame_bin, label, driver, bin_path, bhint)
        if not _check_target_caps(out, req_caps=req_c, forbid_caps=forb_c, check_strict=check_strict):
            failures += 1
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, known):
            failures += 1
    return failures


def _run_mame_sparc(
    mame_bin: str,
    label: str,
    driver: str,
    rom_path: str,
    timeout: int = 35,
) -> tuple[bool, str]:
    """Run bare-metal SPARC V7 PROM image on headless MAME sun4_60 (SPARCstation 1)."""
    tmp = tempfile.mkdtemp(prefix=f"og-mame-{driver}-")
    try:
        romdir = os.path.join(tmp, driver)
        os.makedirs(romdir, exist_ok=True)
        shutil.copyfile(rom_path, os.path.join(romdir, "ss1v29.rom"))

        log_path = os.path.join(tmp, "console.log")
        lua_path = os.path.join(tmp, "run.lua")
        lua_src = f"""
local printed = 0
local outf = io.open({log_path!r}, "wb")
emu.register_frame_done(function()
  local cpu = manager.machine.devices[":maincpu"]
  local mem = cpu.spaces["asi11"]
  local con_ptr = mem:read_u32(0x0007f000)
  local n = mem:read_u32(0x0007f004)
  local done = mem:read_u32(0x0007f008)
  if con_ptr == 0x00070000 and n > printed and n <= 56000 then
    for i = printed, n - 1 do
      outf:write(string.char(mem:read_u8(con_ptr + i)))
    end
    outf:flush()
    printed = n
  end
  if con_ptr == 0x00070000 and done ~= 0 then
    outf:flush()
    outf:close()
    manager.machine:exit()
  end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua_src)

        cmd = [
            mame_bin, driver,
            "-rompath", tmp,
            "-video", "none",
            "-sound", "none",
            "-nothrottle",
            "-skip_gameinfo",
            "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            pass
        out = ""
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="latin-1", errors="replace") as f:
                out = f.read()
        return _print_interesting(out), out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_sparc(mame_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "sparc")
    elf_path = os.path.join(bdir, "opcode-gym-sparc-linux.elf")
    rom_path = os.path.join(bdir, "opcode-gym-sparc-mame.bin")
    failures = 0

    # Known genuine QEMU 8.2.2 SPARC bugs (verified via -d in_asm,cpu & Oracle SPARC manual):
    # - qemu-sparc (32-bit V8): SDIVcc with negative divisor returns 0 (Z=1) instead of 0x7fffffff (V=1)
    # - qemu-sparc (32-bit V7/V8): repurposed op3=0x2C (SPARClite SCAN / V9 MOVcc) does not trap illegal_instruction;
    #   128-bit Quad FPU (CAP_SPARC_FPU_QUAD=0x1000) also leaks on V7/MicroSPARC/SuperSPARC
    # - qemu-sparc32plus (64-bit V9): SDIVcc on negative dividend (-7/3) saturates to 0x7fffffff (V=1)
    # - qemu-sparc32plus/sparc64 VIS 2: BSHUFFLE reverses the 8 destination bytes; EDGE8N(2,5) omits right-mask AND
    qemu_sparc32_v7_known = {"guard.op2c_ill.0"}
    qemu_sparc32_known = {"cpu.v8.div_sat.sdiv_ovf_pos", "guard.op2c_ill.0"}
    qemu_sparc32p_known = {"cpu.v8.div_sat.sdiv_neg", "cpu.vis2.bshuffle.0", "cpu.vis2.edge8n.0"}

    qemu_sparc = shutil.which("qemu-sparc") or ""
    if qemu_sparc and os.path.exists(elf_path):
        for label, cpu_arg, known, req_c, forb_c, k_leak in [
            ("qemu-sparc (SPARC V7: MicroSPARC -mul,-div,-fsmuld)", "TI MicroSparc I,-mul,-div,-fsmuld", qemu_sparc32_v7_known, 0x0053, 0x1fac, 0x1000),
            ("qemu-sparc (SPARC V8: TI MicroSPARC I, no FSMULD)",   "TI MicroSparc I", qemu_sparc32_known, 0x0057, 0x1fa8, 0x1000),
            ("qemu-sparc (SPARC V8: TI SuperSPARC II)",             "TI SuperSPARC II".replace("SuperSPARC", "SuperSparc"), qemu_sparc32_known, 0x005f, 0x1fa0, 0x1000),
            ("qemu-sparc (SPARC V8e: LEON3 + CASA + Quad FPU)",     "LEON3", qemu_sparc32_known, 0x125f, 0x0d20, 0x0000),
        ]:
            ok, out = run_cmd(label, [qemu_sparc, "-cpu", cpu_arg, elf_path], timeout=30)
            if not _check_target_caps(out, req_caps=req_c, forbid_caps=forb_c, known_leak_caps=k_leak, check_strict=check_strict):
                failures += 1
            if check_strict:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, known):
                failures += 1

    qemu_sparc32p = shutil.which("qemu-sparc32plus") or ""
    if qemu_sparc32p and os.path.exists(elf_path):
        ok, out = run_cmd(
            "qemu-sparc32plus (UltraSPARC III V8+ / VIS 1+2 / Quad)",
            [qemu_sparc32p, "-cpu", "Sun UltraSparc III,+float128", elf_path],
            timeout=30,
        )
        if not _check_target_caps(out, req_caps=0x1c7f, forbid_caps=0x0300, check_strict=check_strict):
            failures += 1
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, qemu_sparc32p_known):
            failures += 1

    # Known genuine MAME v0.264 sparcv7 bugs (verified on sun4_60 vs SPARC V7/V8 manual & QEMU):
    # - ctl.flow.bicc_all.ovf: BLE/BG ignore V=1 when N=0, Z=0 (0x80000000 - 1)
    # - fp.v7.cmp_fbfcc.unord: FCMPd(NaN, 1.0) sets fcc=2 (gt) instead of fcc=3 (unordered)
    # - fp.v7.fsr_aexc.nv: FDIVs(0.0, 0.0) sets FSR.aexc.DZ (0x040) instead of NV (0x200)
    # - guard.no_fsmuld.0: MAME sparcv7 fails to raise fp_exception (unimplemented_FPop) on V8 FSMULD
    mame_sparcv7_known = {
        "ctl.flow.bicc_all.ovf",
        "fp.v7.cmp_fbfcc.unord",
        "fp.v7.fsr_aexc.nv",
        "guard.no_fsmuld.0",
    }
    if mame_bin and os.path.exists(mame_bin) and os.path.exists(rom_path):
        ok, out = _run_mame_sparc(mame_bin, "mame sun4_60 (SPARCstation 1 V7 Supervisor)", "sun4_60", rom_path)
        if not _check_target_caps(out, req_caps=0x00d3, forbid_caps=0x1f2c, check_strict=check_strict):
            failures += 1
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, mame_sparcv7_known):
            failures += 1

    return failures


def run_sparc64(check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "sparc64")
    elf_path = os.path.join(bdir, "opcode-gym-sparc64-linux.elf")
    qemu_s64 = shutil.which("qemu-sparc64") or ""
    if not qemu_s64 or not os.path.exists(elf_path):
        print("(qemu-sparc64 not found, skipping sparc64)")
        return 0
    # Known genuine QEMU 8.2.2 VIS 2 bugs (Oracle SPARC 2011 p.122 & p.147):
    # - cpu64.vis2.bshuffle.0: BSHUFFLE reverses the 8 destination bytes
    # - cpu64.vis2.edge8n.0: EDGE8N(2, 5) omits right-mask AND (returns 0x3f instead of 0x3c)
    vis2_known = {"cpu64.vis2.bshuffle.0", "cpu64.vis2.edge8n.0"}
    failures = 0
    for label, cpu_arg, known in [
        ("qemu-sparc64 (TI UltraSPARC I, VIS 1 only)",          "TI UltraSparc I,-vis2", set()),
        ("qemu-sparc64 (Sun UltraSPARC III, VIS 1+2 + Quad)",   "Sun UltraSparc III,+float128", vis2_known),
        ("qemu-sparc64 (Fujitsu SPARC64 V, VIS 1+2)",           "Fujitsu Sparc64 V", vis2_known),
        ("qemu-sparc64 (Sun UltraSPARC T1 Niagara, VIS 1+2)",   "Sun UltraSparc T1", vis2_known),
    ]:
        ok, out = run_cmd(label, [qemu_s64, "-cpu", cpu_arg, elf_path], timeout=30)
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, known):
            failures += 1
    return failures


def _run_mame_m68k(
    mame_bin: str,
    label: str,
    driver: str,
    bin_path: str,
    meta_path: str,
    load_addr: int,
    board_hint: int,
    timeout: int = 35,
) -> tuple[bool, str]:
    """Run bare-metal M68k Supervisor-mode binary on headless MAME (68ksbc, 3b1, next, mvme162)."""
    with open(bin_path, "rb") as f:
        raw = bytearray(f.read())
    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)
    for off in meta["relocs32"]:
        (val,) = struct.unpack_from(">I", raw, off)
        struct.pack_into(">I", raw, off, (val + load_addr) & 0xffffffff)
    entry_addr = (load_addr + meta["entry_offset"]) & 0xffffffff

    tmp = tempfile.mkdtemp(prefix=f"og-mame-{driver}-")
    try:
        romdir = os.path.join(tmp, driver)
        os.makedirs(romdir, exist_ok=True)
        reloc_bin = os.path.join(tmp, "payload.bin")
        with open(reloc_bin, "wb") as f:
            f.write(raw)

        # Create dummy boot ROM(s):
        # - For 68ksbc (68000, no VBR): place the relocated 1024-byte vector table
        #   at ROM 0x0000..0x03FF, with initial PC pointing to a `bra.s *` loop at 0x0400
        #   until Lua loads RAM and jumps to entry_addr!
        # - For 68010/68030/68040 (3b1, next, mvme162): dummy ROM loops on `bra.s *`
        #   at 0x0008, then Lua loads RAM at load_addr and sets PC = entry_addr
        #   (where _start installs VBR = load_addr).
        if driver == "68ksbc":
            rom = bytearray(12152)
            rom[0:1024] = raw[0:1024]
            struct.pack_into(">II", rom, 0, load_addr + 0x20000, 0x00000400)
            # Spin at 0x0400 until Lua writes board_hint != 0 at load_addr+0x41c, then jmp entry_addr!
            #   0x0400: tst.l (load_addr+0x41c).l  -> 4ab9 <addr32>
            #   0x0406: beq.s 0x0400               -> 67f8
            #   0x0408: jmp   (entry_addr).l       -> 4ef9 <entry32>
            struct.pack_into(">HIHHI", rom, 0x0400, 0x4ab9, load_addr + 0x41c, 0x67f8, 0x4ef9, entry_addr)
            with open(os.path.join(romdir, "t68k.bin"), "wb") as f:
                f.write(rom)
        elif driver == "3b1":
            rom16k = bytearray(16384)
            struct.pack_into(">IIH", rom16k, 0, 0x00440000, 0x00000008, 0x60fe)
            # 3b1 bootrom is byte-interleaved across two 8 KB chips (even/odd)
            with open(os.path.join(romdir, "72-00617.15c"), "wb") as f:
                f.write(bytes(rom16k[0::2]))
            with open(os.path.join(romdir, "72-00616.14c"), "wb") as f:
                f.write(bytes(rom16k[1::2]))
        elif driver == "next":
            rom64k = bytearray(65536)
            struct.pack_into(">IIH", rom64k, 0, 0x04040000, 0x00000008, 0x60fe)
            with open(os.path.join(romdir, "rev_1.2.bin"), "wb") as f:
                f.write(rom64k)
        elif driver == "mvme162":
            rom512k = bytearray(524288)
            struct.pack_into(">IIH", rom512k, 0, 0x00040000, 0x00000008, 0x60fe)
            with open(os.path.join(romdir, "162bug_4.0.bin"), "wb") as f:
                f.write(rom512k)
        else:
            raise ValueError(f"unknown MAME M68k driver: {driver}")

        log_path = os.path.join(tmp, "console.log")
        lua_path = os.path.join(tmp, "run.lua")
        lua_src = f"""
local loaded = false
local printed = 0
local outf = io.open({log_path!r}, "wb")
local base = {load_addr:#x}
emu.register_frame_done(function()
  local cpu = manager.machine.devices[":maincpu"]
  local mem = cpu.spaces["program"]
  if not loaded then
    loaded = true
    local f = assert(io.open({reloc_bin!r}, "rb"))
    local data = f:read("*a")
    f:close()
    for i = 1, #data do
      mem:write_u8(base + i - 1, string.byte(data, i))
    end
    mem:write_u32(base + 0x410, 0)
    mem:write_u32(base + 0x414, 0)
    mem:write_u32(base + 0x418, 0)
    mem:write_u32(base + 0x41c, {board_hint})
    {"" if driver == "68ksbc" else f'cpu.state["SR"].value = 0x2700; cpu.state["A7"].value = base + 0x20000; cpu.state["PC"].value = {entry_addr:#x}'}
    return
  end
  local con_ptr = mem:read_u32(base + 0x410)
  local len_word = mem:read_u32(base + 0x414)
  local n = len_word & 0x7fffffff
  if con_ptr ~= 0 and n > printed and n <= 65500 then
    for i = printed, n - 1 do
      outf:write(string.char(mem:read_u8(con_ptr + i)))
    end
    outf:flush()
    printed = n
  end
  if (len_word & 0x80000000) ~= 0 then
    outf:flush()
    outf:close()
    manager.machine:exit()
  end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua_src)

        cmd = [
            mame_bin, driver,
            "-rompath", tmp,
            "-video", "none",
            "-sound", "none",
            "-nothrottle",
            "-skip_gameinfo",
            "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            pass
        out = ""
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="latin-1", errors="replace") as f:
                out = f.read()
        return _print_interesting(out), out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_m68k(mame_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "m68k")
    elf_path = os.path.join(bdir, "opcode-gym-m68k-linux.elf")
    bin_path = os.path.join(bdir, "opcode-gym-m68k-mame.bin")
    meta_path = os.path.join(bdir, "opcode-gym-m68k-mame.json")
    failures = 0

    # Known genuine QEMU 8.2.2 target/m68k bugs (verified via -d in_asm,op & M68000PRM):
    # - m68000: leaks 68010 MOVE CCR, 68020 EXTB.L, and misdecodes PACK as OR.W
    # - m68010: leaks 68020 EXTB.L and misdecodes PACK as OR.W
    # - m68020/030/040: PACK/UNPK misdecoded as 2-byte OR.W/OR.L; CMP2/CHK2 unimplemented (raise SIGILL)
    # - m68060: PACK/UNPK misdecoded; CAS2 fails to trap unimplemented; MOVE16 missing (CAP_68040=0x08)
    qemu_000_known = {"guard.no_68010.move_ccr", "guard.no_68010.extb_l", "guard.no_68010.pack"}
    qemu_010_known = {"guard.no_68020.extb_l", "guard.no_68020.pack"}
    qemu_020_known = {
        "cpu.68020_alu.pack_unpk.0",
        "cpu.68020_full.cas2_cmp2.cmp2",
        "trap.user.68020_traps.chk2",
    }
    qemu_060_known = {"cpu.68020_alu.pack_unpk.0", "guard.68060_removed.cas2"}

    qemu_m68k = shutil.which("qemu-m68k") or ""
    if qemu_m68k and os.path.exists(elf_path):
        for label, cpu_arg, known, req_c, forb_c, k_leak, k_miss in [
            ("qemu-m68k (MC68000 Linux user-mode)",                "m68000", qemu_000_known, 0x00, 0xff, 0x00, 0x00),
            ("qemu-m68k (MC68010 Linux user-mode)",                "m68010", qemu_010_known, 0x01, 0xfe, 0x00, 0x00),
            ("qemu-m68k (MC68020 + 68881 FPU Linux user-mode)",    "m68020", qemu_020_known, 0x67, 0x98, 0x80, 0x00),
            ("qemu-m68k (MC68030 + 68882 FPU Linux user-mode)",    "m68030", qemu_020_known, 0x67, 0x98, 0x80, 0x00),
            ("qemu-m68k (MC68040 + FPU Linux user-mode)",          "m68040", qemu_020_known, 0xaf, 0x10, 0x00, 0x00),
            ("qemu-m68k (MC68060 + FPU Linux user-mode)",          "m68060", qemu_060_known, 0xbb, 0x04, 0x00, 0x08),
        ]:
            ok, out = run_cmd(label, [qemu_m68k, "-cpu", cpu_arg, elf_path], timeout=30)
            if not _check_target_caps(
                out, req_caps=req_c, forbid_caps=forb_c,
                known_leak_caps=k_leak, known_missing_caps=k_miss, check_strict=check_strict
            ):
                failures += 1
            if check_strict:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, known):
                failures += 1

    # Known genuine MAME v0.264 Musashi m68030/m68040 bugs (both pass on MAME's new 68000 core):
    # - priv.m68k.sr_usp.divs_min_m1: DIVS.W 0x80000000 / -1 zeroes Dn and clears V instead of preserving Dn with V=1
    # - mame next (MC68030): leaks 68040 MOVE16 (CAP_68040 = 0x08)
    mame_musashi_known = {"priv.m68k.sr_usp.divs_min_m1"}
    if mame_bin and os.path.exists(mame_bin) and os.path.exists(bin_path):
        for label, driver, load_addr, bhint, known, req_c, forb_c, k_leak in [
            ("mame 68ksbc (MC68000 Supervisor + traps)",           "68ksbc",  0x00010000, 1, set(),              0x100, 0x0ff, 0x00),
            ("mame next (MC68030 + 68882 FPU Supervisor + traps)", "next",    0x04000000, 3, mame_musashi_known, 0x167, 0x098, 0x08),
            ("mame mvme162 (MC68040 + FPU Supervisor + traps)",    "mvme162", 0x00010000, 4, mame_musashi_known, 0x12f, 0x010, 0x00),
        ]:
            ok, out = _run_mame_m68k(mame_bin, label, driver, bin_path, meta_path, load_addr, bhint)
            if not _check_target_caps(
                out, req_caps=req_c, forbid_caps=forb_c,
                known_leak_caps=k_leak, check_strict=check_strict
            ):
                failures += 1
            if check_strict:
                if not ok:
                    failures += 1
            elif _unexpected_fails(out, known):
                failures += 1

    return failures


def _run_mame_i860(
    mame_bin: str,
    label: str,
    bin_path: str,
    timeout: int = 35,
) -> tuple[bool, str]:
    """Run opcode-gym-i860-mame.bin on MAME shadfgtr (:vid_0 Intel i860XR @ 20 MHz)."""
    img_bytes = open(bin_path, "rb").read()
    base = 0xfffc0000
    td = tempfile.mkdtemp(prefix="og-mame-i860-")
    rdir = os.path.join(td, "shadfgtr")
    os.makedirs(rdir)
    out_path = os.path.join(td, "con.out")
    lua_path = os.path.join(td, "run.lua")
    try:
        roms = [
            ("shadfgtr.b49", 524288), ("shadfgtr.b51", 524288),
            ("shadfgtr.b42", 131072), ("shadfgtr.b33", 131072),
            ("shadfgtr.b41", 524288), ("shadfgtr.b37", 524288),
            ("shadfgtr.b53", 2048),
            ("shadfgtr.u55", 524288), ("shadfgtr.u57", 524288),
            ("shadfgtr.u54", 524288), ("shadfgtr.u56", 524288),
            ("shadfgtr.u51", 497),
        ]
        for name, sz in roms:
            buf = bytearray(sz)
            if name == "shadfgtr.b49":
                # 68k idle stub: SP=0x00208000, PC=0x00000010, @0x10: bra.s . (0x60fe)
                buf[0:4] = bytes([0x00, 0x80, 0x00, 0x00])
                buf[8] = 0x60
            elif name == "shadfgtr.b51":
                buf[0:4] = bytes([0x20, 0x00, 0x00, 0x10])
                buf[8] = 0xfe
            with open(os.path.join(rdir, name), "wb") as f:
                f.write(buf)

        img_file = os.path.join(td, "i860.bin")
        with open(img_file, "wb") as f:
            f.write(img_bytes)

        lua = f"""
local loaded = false
local exited = false
local frames = 0
local BASE = 0x{base:08x}
emu.register_frame_done(function()
    if exited then return end
    frames = frames + 1
    local cpu = manager.machine.devices[":vid_0"]
    local mem = cpu.spaces["program"]
    local m68k = manager.machine.devices[":maincpu"].spaces["program"]
    if not loaded then
        loaded = true
        -- Zero 256 KiB RAM (0xfffc0000..0xffffffff)
        for off = 0, 0x3fffc, 4 do
            mem:write_u32(BASE + off, 0)
        end
        -- Load i860 image at 0xfffc0000
        local f = assert(io.open({img_file!r}, "rb"))
        local data = f:read("*all")
        f:close()
        local n = #data
        local i = 1
        while i + 3 <= n do
            local b0, b1, b2, b3 = data:byte(i, i + 3)
            local w = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
            mem:write_u32(BASE + (i - 1), w)
            i = i + 4
        end
        -- Initial reset vector at 0xffffff00 -> jump to 0xfffc0000
        mem:write_u32(0xffffff00, 0xec1ffffc) -- orh 0xfffc, r0, r31
        mem:write_u32(0xffffff04, 0x4000f800) -- bri r31
        mem:write_u32(0xffffff08, 0xa0000000) -- nop
        -- Release vid_0 from BUS_HOLD and RESET
        m68k:write_u16(0x4c0000, 0)
        return
    end
    local done = mem:read_u32(BASE + 0x08)
    if done ~= 0 or frames >= 600 then
        exited = true
        local clen = mem:read_u32(BASE + 0x0c)
        local cptr = mem:read_u32(BASE + 0x10)
        local chars = {{}}
        if clen > 16384 then clen = 16384 end
        for j = 0, clen - 1 do
            chars[j + 1] = string.char(mem:read_u8(cptr + j))
        end
        local of = assert(io.open({out_path!r}, "wb"))
        of:write(table.concat(chars))
        if done == 0 then
            of:write(string.format("\\n[TIMEOUT frames=%d PC=0x%08x PSR=0x%08x FIR=0x%08x]\\n",
                frames, cpu.state["PC"].value, cpu.state["PSR"].value, cpu.state["FIR"].value))
        elseif done == 99 then
            of:write(string.format("\\n[FATAL TRAP PC=0x%08x PSR=0x%08x FIR=0x%08x]\\n",
                cpu.state["PC"].value, cpu.state["PSR"].value, cpu.state["FIR"].value))
        end
        of:close()
        manager.machine:exit()
    end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua)

        cmd = [
            mame_bin, "shadfgtr", "-rompath", td,
            "-video", "none", "-sound", "none", "-nothrottle",
            "-skip_gameinfo", "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 10)
        except subprocess.TimeoutExpired:
            print("  TIMEOUT")
        out = open(out_path, "r", encoding="latin-1", errors="replace").read() if os.path.exists(out_path) else ""
        return _print_interesting(out), out
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_i860(mame_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "i860")
    bin_path = os.path.join(bdir, "opcode-gym-i860-mame.bin")
    failures = 0
    if not (mame_bin and os.path.exists(mame_bin) and os.path.exists(bin_path)):
        print("(mame or i860 binary not found, skipping)")
        return 0
    # Known genuine MAME v0.264 Intel i860XR CPU bugs (verified in i860dec.hxx vs PRM May 1991):
    # - int.alu.adds.{3,4,5,6,8}: insn_adds inverts overflow check (sa != sb instead of sa == sb)
    #   and computes CC via `(int32_t)src2 < -(int32_t)src1` (overflows on 0x80000000 / 0x7fffffff+1)
    # - fp.scalar.fmlow.0: insn_fmlow multiplies raw IEEE-754 bit patterns instead of 53-bit mantissas
    # - fp.scalar.fix_rm.{0..4}: fp_decode_tbl[0x32] ([p]fix) is nullptr ("FIXME: nyi")
    # - behav.big_endian.epsr_be.0: EPSR.BE=1 big-endian data mode is never applied to loads/stores
    # - trap.core.intovr_trap.0: core_esc_decode_tbl[8] is indexed with `insn & 0x3` instead of `& 0x7`,
    #   making slot 4 (insn_intovr) unreachable
    # - trap.core.fp_trap.0: SET_PSR_FT(1) is disabled behind `if (0 /* GET_FSR_FTE() */)`
    mame_i860_known = {
        "int.alu.adds.3", "int.alu.adds.4", "int.alu.adds.5", "int.alu.adds.6", "int.alu.adds.8",
        "fp.scalar.fmlow.0",
        "fp.scalar.fix_rm.0", "fp.scalar.fix_rm.1", "fp.scalar.fix_rm.2",
        "fp.scalar.fix_rm.3", "fp.scalar.fix_rm.4",
        "behav.big_endian.epsr_be.0",
        "trap.core.intovr_trap.0",
        "trap.core.fp_trap.0",
    }
    ok, out = _run_mame_i860(mame_bin, "mame shadfgtr (Intel i860XR @ 20 MHz + traps)", bin_path)
    if not _check_target_caps(out, req_caps=0x8f, forbid_caps=0x10, check_strict=check_strict):
        failures += 1
    if check_strict:
        if not ok:
            failures += 1
    elif _unexpected_fails(out, mame_i860_known):
        failures += 1
    return failures


def _run_mame_pdp11(
    mame_bin: str,
    label: str,
    driver: str,
    cpu_tag: str,
    board_hint: int,
    bin_path: str,
    timeout: int = 35,
) -> tuple[bool, str]:
    """Run opcode-gym-pdp11.bin on headless MAME (pdp11ub T11, bk0010 K1801VM1, uknc K1801VM2)."""
    img_bytes = open(bin_path, "rb").read()
    td = tempfile.mkdtemp(prefix=f"og-mame-{driver}-")
    rdir = os.path.join(td, driver)
    os.makedirs(rdir)
    out_path = os.path.join(td, "con.out")
    lua_path = os.path.join(td, "run.lua")
    try:
        if driver == "pdp11ub":
            # 4 x 512B M9301-YA PROMs (fill with 0o000777 = `br .` so CPU idles until Lua loads RAM)
            idle = struct.pack("<H", 0o000777) * 256
            for fn in ("23-034a9.bin", "23-035a9.bin", "23-036a9.bin", "23-037a9.bin"):
                with open(os.path.join(rdir, fn), "wb") as f:
                    f.write(idle)
            # RX01 controller PROMs required by MAME pdp11ub device tree
            for fn in (
                "23-111a2.e13", "23-421a2.e3", "23-257a2.e14", "23-258a2.e4",
                "23-115a2.e15", "23-116a2.e5", "23-117a2.e16", "23-118a2.e6",
                "23-259a2.e17", "23-260a2.e7", "23-121a2.e18", "23-122a2.e8",
            ):
                with open(os.path.join(rdir, fn), "wb") as f:
                    f.write(b"\x00" * 256)
        elif driver == "bk0010":
            for fn, sz in (("monit10.rom", 0x2000), ("focal.rom", 0x2000), ("tests.rom", 0x1f80)):
                buf = bytearray(struct.pack("<H", 0o000777) * (sz // 2))
                with open(os.path.join(rdir, fn), "wb") as f:
                    f.write(buf)
        elif driver == "uknc":
            buf = bytearray(struct.pack("<H", 0o000777) * (0x8000 // 2))
            with open(os.path.join(rdir, "uknc.rom"), "wb") as f:
                f.write(buf)
        else:
            raise ValueError(f"unsupported MAME PDP-11 driver {driver!r}")

        img_file = os.path.join(td, "pdp11.bin")
        with open(img_file, "wb") as f:
            f.write(img_bytes)

        lua = f"""
local loaded = false
local exited = false
local frames = 0
local tap_handle = nil
local out_chars = {{}}
emu.register_frame_done(function()
    if exited then return end
    frames = frames + 1
    local cpu = manager.machine.devices[{cpu_tag!r}]
    local mem = cpu.spaces["program"]
    if not loaded then
        loaded = true
        -- Zero 32 KiB RAM (0x0000..0x7fff)
        for off = 0, 0x7ffe, 2 do
            mem:write_u16(off, 0)
        end
        -- Load PDP-11 binary at 0x0200
        local f = assert(io.open({img_file!r}, "rb"))
        local data = f:read("*all")
        f:close()
        local n = #data
        local i = 1
        while i + 1 <= n do
            local b0, b1 = data:byte(i, i + 1)
            mem:write_u16(0x0200 + (i - 1), b0 + b1 * 256)
            i = i + 2
        end
        -- Configure MAME mailbox mode + board hint
        mem:write_u16(0x0208, 1)
        mem:write_u16(0x020a, {board_hint})
        -- Install instant write tap on _hdr_tx_word (0x0206)
        tap_handle = mem:install_write_tap(0x0206, 0x0207, "og_tx", function(offset, data, mask)
            out_chars[#out_chars + 1] = string.char(data & 0xff)
        end)
        cpu.state["PSW"].value = 0
        cpu.state["SP"].value = 0x7800
        cpu.state["PC"].value = 0x0200
        return
    end
    local done = mem:read_u16(0x0204)
    if done ~= 0 or frames >= 3000 then
        exited = true
        local of = assert(io.open({out_path!r}, "wb"))
        of:write(table.concat(out_chars))
        if done == 0 then
            of:write(string.format("\\n[TIMEOUT frames=%d PC=%06o SP=%06o PSW=%03o]\\n",
                frames, cpu.state["PC"].value, cpu.state["SP"].value, cpu.state["PSW"].value))
        elseif done == 99 then
            local sp = cpu.state["SP"].value
            of:write(string.format("\\n[FATAL TRAP PC=%06o SP=%06o PSW=%03o R4=%06o R5=%06o fPC=0x%04x fPSW=%03o]\\n",
                cpu.state["PC"].value, sp, cpu.state["PSW"].value,
                cpu.state["R4"].value, cpu.state["R5"].value,
                mem:read_u16(sp), mem:read_u16(sp + 2)))
        end
        of:close()
        manager.machine:exit()
    end
end)
"""
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(lua)

        cmd = [
            mame_bin, driver, "-rompath", td,
            "-video", "none", "-sound", "none", "-nothrottle",
            "-skip_gameinfo", "-seconds_to_run", str(timeout),
            "-autoboot_script", lua_path,
        ]
        print(f"\n=== {label} ===")
        print("$ " + " ".join(cmd))
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 10)
        except subprocess.TimeoutExpired:
            print("  TIMEOUT")
        out = open(out_path, "r", encoding="latin-1", errors="replace").read() if os.path.exists(out_path) else ""
        return _print_interesting(out), out
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _run_simh_pdp11(
    simh_bin: str,
    label: str,
    cpu_cmds: list[str],
    lda_path: str,
    timeout: int = 15,
) -> tuple[bool, str]:
    """Run opcode-gym-pdp11.lda on OpenSIMH pdp11 simulator via DL11 console."""
    script = "\n".join(cpu_cmds + [f"load {lda_path}", "go", "quit", ""])
    print(f"\n=== {label} ===")
    print(f"$ {simh_bin}  [{'; '.join(cpu_cmds)}]")
    try:
        p = subprocess.run(
            [simh_bin],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (p.stdout + "\n" + p.stderr).replace("\r", "")
    except subprocess.TimeoutExpired:
        print("  TIMEOUT")
        out = ""
    return _print_interesting(out), out


def run_pdp11(mame_bin: str, simh_bin: str, check_strict: bool) -> int:
    bdir = os.path.join(REPO_ROOT, "build", "pdp11")
    bin_path = os.path.join(bdir, "opcode-gym-pdp11.bin")
    lda_path = os.path.join(bdir, "opcode-gym-pdp11.lda")
    failures = 0

    if simh_bin and os.path.exists(simh_bin) and os.path.exists(lda_path):
        for label, cpu_cmds, req_c, forb_c in [
            ("opensimh pdp11 (11/20 KA11: base ISA only + odd-addr trap + 11/20 quirks)",
             ["set cpu 11/20"], 0x601, 0x1fe),
            ("opensimh pdp11 (11/03 LSI-11 + KEV11-B EIS/FIS + MXPS, no odd-addr trap)",
             ["set cpu 11/03", "set cpu eis", "set cpu fis"], 0x29f, 0x560),
            ("opensimh pdp11 (11/40 KD11-A + KE11-E EIS + KE11-F FIS + odd-addr trap)",
             ["set cpu 11/40", "set cpu fis"], 0x68f, 0x170),
            ("opensimh pdp11 (11/45 KB11-A + EIS + FP11 + SPL + odd-addr trap)",
             ["set cpu 11/45", "set cpu fpp"], 0x74f, 0x0b0),
            ("opensimh pdp11 (11/23 F-11: MFPT=3, EIS, FP11, MXPS, no odd-addr trap)",
             ["set cpu 11/23", "set cpu fpp"], 0x33f, 0x4c0),
            ("opensimh pdp11 (11/73 J-11: MFPT=5, EIS, FP11, MXPS, SPL, odd-addr trap)",
             ["set cpu 11/73", "set cpu fpp"], 0x77f, 0x080),
        ]:
            ok, out = _run_simh_pdp11(simh_bin, label, cpu_cmds, lda_path)
            if not _check_target_caps(out, req_caps=req_c, forbid_caps=forb_c, check_strict=check_strict):
                failures += 1
            if not ok:
                failures += 1

    if not (mame_bin and os.path.exists(mame_bin) and os.path.exists(bin_path)):
        print("(mame or pdp11 binary not found, skipping MAME)")
        return failures
    # Known genuine MAME v0.264 t11/k1801vm2 bugs:
    # - behav.traps.tbit_rti.0: MAME v0.264 does not implement PSW T-bit single-step trace traps (vec 014)
    # - uknc (K1801VM2): MAME v0.264 omits EIS (MUL/DIV/ASH/ASHC, CAP_PDP11_EIS=0x08) on K1801VM2
    mame_pdp11_known = {"behav.traps.tbit_rti.0"}
    for label, driver, cpu_tag, bhint, req_c, forb_c, k_miss in [
        ("mame pdp11ub (DEC T11 / PDP-11/21: LEIS no MARK, MXPS, MFPT=4)", "pdp11ub", ":maincpu", 1, 0x233, 0x5cc, 0x000),
        ("mame uknc (K1801VM2: LEIS + MARK + MXPS, no MFPT)",              "uknc",    ":subcpu",  3, 0x21f, 0x5e0, 0x008),
    ]:
        ok, out = _run_mame_pdp11(mame_bin, label, driver, cpu_tag, bhint, bin_path)
        if not _check_target_caps(
            out, req_caps=req_c, forbid_caps=forb_c,
            known_missing_caps=k_miss, check_strict=check_strict
        ):
            failures += 1
        if check_strict:
            if not ok:
                failures += 1
        elif _unexpected_fails(out, mame_pdp11_known):
            failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["alpha", "i860", "m68k", "m88k", "mips", "mipsel", "ns32k", "pdp11", "ppc", "sparc", "sparc64", "x86_16", "all"])
    ap.add_argument("--gxemul", default=os.path.join(REPO_ROOT, "..", "gxemul", "gxemul"))
    ap.add_argument("--lemu", default=os.path.join(REPO_ROOT, "..", "lemu", "build-sys"))
    ap.add_argument("--qemu", default=shutil.which("qemu-alpha") or "")
    ap.add_argument("--mame", default=shutil.which("mame") or ("/usr/games/mame" if os.path.exists("/usr/games/mame") else ""))
    ap.add_argument("--simh", default=shutil.which("pdp11") or os.path.join(REPO_ROOT, "..", "simh", "BIN", "pdp11"))
    ap.add_argument("--check-qemu", action="store_true")
    ap.add_argument("--check-gxemul-known", action="store_true")
    args = ap.parse_args()

    failures = 0
    if args.arch in ("alpha", "all"):
        failures += run_alpha(args.gxemul, args.qemu, args.check_qemu)
    if args.arch in ("i860", "all"):
        failures += run_i860(args.mame, args.check_qemu)
    if args.arch in ("m68k", "all"):
        failures += run_m68k(args.mame, args.check_qemu)
    if args.arch in ("m88k", "all"):
        failures += run_m88k(args.gxemul, args.check_gxemul_known)
    if args.arch in ("mips", "all"):
        failures += run_mips(args.gxemul, args.lemu, big_endian=True, check_known=args.check_gxemul_known)
    if args.arch in ("mipsel", "all"):
        failures += run_mips(args.gxemul, args.lemu, big_endian=False, check_known=args.check_gxemul_known)
    if args.arch in ("ns32k", "all"):
        failures += run_ns32k(args.mame, args.check_qemu)
    if args.arch in ("pdp11", "all"):
        failures += run_pdp11(args.mame, args.simh, args.check_qemu)
    if args.arch in ("ppc", "all"):
        failures += run_ppc(args.gxemul, args.lemu, args.check_qemu, args.check_gxemul_known)
    if args.arch in ("sparc", "all"):
        failures += run_sparc(args.mame, args.check_qemu)
    if args.arch in ("sparc64", "all"):
        failures += run_sparc64(args.check_qemu)
    if args.arch in ("x86_16", "all"):
        failures += run_x86_16(args.mame, args.check_qemu)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
