#!/usr/bin/env python3
"""
Build driver for opcode-gym (MIT License).

Zero external cross-compiler required: compiles core/harness.c with tools/minicc,
generates architecture test suites, assembles with tools/asm/<arch>.py, and
emits all standalone & user-mode targets in build/<arch>/.

Usage:
  python3 tools/build.py alpha
"""

from __future__ import annotations

import json
import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from arch.alpha.gen_suite import build_alpha_suite
from arch.i860.gen_suite import build_i860_suite
from arch.m68k.gen_suite import build_m68k_suite
from arch.m88k.gen_suite import build_m88k_suite
from arch.mips.gen_suite import build_mips_suite
from arch.ns32k.gen_suite import build_ns32k_suite
from arch.pdp11.gen_suite import build_pdp11_suite
from arch.ppc.gen_suite import build_ppc_suite
from arch.sparc.gen_suite import build_sparc_suite
from arch.sparc64.gen_suite import build_sparc64_suite
from arch.x86_16.gen_suite import build_x86_16_suite
from tools.asm.alpha import AlphaAssembler
from tools.asm.i860 import I860Assembler
from tools.asm.m68k import M68kAssembler
from tools.asm.m88k import M88kAssembler
from tools.asm.mips import MipsAssembler
from tools.asm.ns32k import Ns32kAssembler
from tools.asm.pdp11 import PDP11Assembler
from tools.asm.ppc import PpcAssembler
from tools.asm.sparc import SparcAssembler
from tools.asm.x86_16 import X86_16Assembler
from tools.coverage import validate as validate_coverage
from tools.img.aout_sparc import OBP_LOAD_ADDR, build_sparc_aout
from tools.img.ecoff import build_ecoff
from tools.img.elf import EM_68K, EM_860, EM_88K, EM_ALPHA, EM_MIPS, EM_NS32K, EM_PPC, EM_SPARC, EM_SPARCV9, build_elf32, build_elf64
from tools.img.mz_exe import build_bios_floppy, build_mz_exe
from tools.img.pdp11_lda import build_pdp11_lda
from tools.img.posix_c import emit_posix_c
from tools.img.srec import build_srec
from tools.img.srm import SRM_LOAD_ADDR, build_srm_bootblock_img, build_srm_raw
from tools.minicc import compile_file


def build_alpha(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="alpha")
    suite_asm, manifest = build_alpha_suite()

    # Validate coverage.yaml against generated suite
    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("alpha", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("gxemul",     "rt/alpha/rt_gxemul.S",      0xfffffc0000010000, "elf64"),
        ("gxemul-pal", "rt/alpha/rt_gxemul_pal.S",  0xfffffc0000000000, "elf64"),
        ("srm",        "rt/alpha/rt_srm.S",         SRM_LOAD_ADDR,      "srm"),
        ("linux",      "rt/alpha/rt_linux.S",       0x0000000120000000, "elf64"),
        ("posix",      "rt/alpha/rt_posix_entry.S", 0x0000000000000000, "posix_c"),
    ]

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = AlphaAssembler()
        # Runtime goes FIRST so .org vectors in rt_gxemul_pal.S sit at offset 0!
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "elf64":
            elf_bytes = build_elf64(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs64=img.relocs64,
                symbols=img.symbols,
                machine=EM_ALPHA,
                big_endian=False,
            )
            out_path = os.path.join(outdir, f"opcode-gym-alpha-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-alpha-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs64)} relocs)")
        elif fmt == "srm":
            # Real SRM BOOTP/TFTP (.net) & bootblock disk (.img) load at 0x20000000.
            # gxemul -E alpha PROM emulation loads KSEG ELFs (0xfffffc0000300000)
            # while mapping HWRPB at 0x10000000.
            elf_bytes = build_elf64(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=0xfffffc0000300000,
                entry_offset=entry_off,
                relocs64=img.relocs64,
                symbols=img.symbols,
                machine=EM_ALPHA,
                big_endian=False,
            )
            elf_path = os.path.join(outdir, "opcode-gym-alpha-srm.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            raw_bytes = build_srm_raw(bytes(img.data), img.relocs64, base_vaddr=base_vaddr)
            net_path = os.path.join(outdir, "opcode-gym-alpha-srm.net")
            with open(net_path, "wb") as f:
                f.write(raw_bytes)
            img_bytes = build_srm_bootblock_img(raw_bytes)
            img_path = os.path.join(outdir, "opcode-gym-alpha-srm.img")
            with open(img_path, "wb") as f:
                f.write(img_bytes)
            print(f"Built {elf_path}, {net_path}, {img_path} ({len(raw_bytes)} raw bytes)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="alpha",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs64,
                ptr_bits=64,
                big_endian=False,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-alpha-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs64)} relocs)")


def build_m88k(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="m88k")
    suite_asm, manifest = build_m88k_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("m88k", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("gxemul", "rt/m88k/rt_gxemul.S",      0x00010000, "elf32"),
        ("mvme",   "rt/m88k/rt_mvme_bug.S",    0x00020000, "mvme"),
        ("posix",  "rt/m88k/rt_posix_entry.S", 0x00000000, "posix_c"),
    ]

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = M88kAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "elf32":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_88K,
                big_endian=True,
            )
            out_path = os.path.join(outdir, f"opcode-gym-m88k-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            lst_path = os.path.join(outdir, f"opcode-gym-m88k-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "mvme":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_88K,
                big_endian=True,
            )
            elf_path = os.path.join(outdir, "opcode-gym-m88k-mvme.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            srec_txt = build_srec(
                image=bytes(img.data),
                base_addr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                big_endian=True,
                header_name="og-m88k",
            )
            srec_path = os.path.join(outdir, "opcode-gym-m88k-mvme.srec")
            with open(srec_path, "w", encoding="ascii") as f:
                f.write(srec_txt)
            print(f"Built {elf_path}, {srec_path} ({len(img.data)} raw bytes, {len(img.relocs32)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="m88k",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=True,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-m88k-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_mips(outdir: str, big_endian: bool) -> None:
    os.makedirs(outdir, exist_ok=True)
    arch_tag = "mips" if big_endian else "mipsel"
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch=arch_tag)
    suite_asm, manifest = build_mips_suite(big_endian=big_endian)

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("mips", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    end_hdr = (
        f".equ HI_OFF, {0 if big_endian else 4}\n"
        f".equ LO_OFF, {4 if big_endian else 0}\n"
        f".equ BE_MODE, {1 if big_endian else 0}\n"
    )

    def subst_regs(src: str) -> str:
        return (
            src.replace("ARG_U64_LO", "$a1" if big_endian else "$a0")
               .replace("RET_U64_HI", "$v0" if big_endian else "$v1")
               .replace("RET_U64_LO", "$v1" if big_endian else "$v0")
        )

    targets = [
        ("gxemul",  "rt/mips/rt_gxemul.S",      0x80010000,         "elf32"),
        ("malta32", "rt/mips/rt_malta.S",       0x80100000,         "elf32"),
        ("malta64", "rt/mips/rt_malta.S",       0xffffffff80100000, "elf64"),
        ("linux",   "rt/mips/rt_linux.S",       0x00400000,         "elf32"),
        ("posix",   "rt/mips/rt_posix_entry.S", 0x00000000,         "posix_c"),
    ]
    if not big_endian:
        targets.append(("dec-prom", "rt/mips/rt_dec_prom.S", 0x80030000, "ecoff"))

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = subst_regs(open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read())
        asm = MipsAssembler(big_endian=big_endian)
        asm.add_source(end_hdr)
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "elf32":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_MIPS,
                big_endian=big_endian,
            )
            out_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "elf64":
            elf_bytes = build_elf64(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs64=[],
                symbols=img.symbols,
                machine=EM_MIPS,
                big_endian=big_endian,
                relocs32=img.relocs32,
            )
            out_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "ecoff":
            ecoff_bytes = build_ecoff(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                big_endian=big_endian,
            )
            eco_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-{name}.ecoff")
            with open(eco_path, "wb") as f:
                f.write(ecoff_bytes)
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_MIPS,
                big_endian=big_endian,
            )
            elf_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-{name}.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            print(f"Built {eco_path}, {elf_path} ({len(ecoff_bytes)} ecoff bytes)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch=arch_tag,
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=big_endian,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, f"opcode-gym-{arch_tag}-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_ppc(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="ppc")
    suite_asm, manifest = build_ppc_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("ppc", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("gxemul", "rt/ppc/rt_gxemul.S",      0x00010000, "elf32"),
        ("prep",   "rt/ppc/rt_prep.S",        0x00010000, "elf32"),
        ("ofw",    "rt/ppc/rt_ofw.S",         0x01000000, "elf32"),
        ("linux",  "rt/ppc/rt_linux.S",       0x10000000, "elf32"),
        ("posix",  "rt/ppc/rt_posix_entry.S", 0x00000000, "posix_c"),
    ]

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = PpcAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "elf32":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_PPC,
                big_endian=True,
            )
            out_path = os.path.join(outdir, f"opcode-gym-ppc-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            if name == "ofw":
                # Also emit flat binary linked at 0x01000000 for QEMU/LEMU OpenBIOS -kernel
                raw_bin = bytearray(img.data)
                for off in img.relocs32:
                    v = struct.unpack_from(">I", raw_bin, off)[0]
                    struct.pack_into(">I", raw_bin, off, (v + base_vaddr) & 0xffffffff)
                bin_path = os.path.join(outdir, f"opcode-gym-ppc-{name}.bin")
                with open(bin_path, "wb") as f:
                    f.write(raw_bin)
            lst_path = os.path.join(outdir, f"opcode-gym-ppc-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="ppc",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=True,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-ppc-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_ns32k(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="ns32k")
    suite_asm, manifest = build_ns32k_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("ns32k", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("mame",  "rt/ns32k/rt_mame.S",        0x00000000, "mame_bin"),
        ("pc532", "rt/ns32k/rt_pc532.S",       0x00008000, "pc532"),
        ("posix", "rt/ns32k/rt_posix_entry.S", 0x00000000, "posix_c"),
    ]

    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = Ns32kAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_off = img.symbols["_start"]
        if fmt == "mame_bin":
            # Self-relocating PIC flat binary: patch header +0x08 (reloc_off) &
            # +0x0c (reloc_count), append uint32 LE relocation table at _image_end.
            raw = bytearray(img.data)
            reloc_off = len(raw)
            reloc_cnt = len(img.relocs32)
            struct.pack_into("<II", raw, 8, reloc_off, reloc_cnt)
            for roff in img.relocs32:
                raw.extend(struct.pack("<I", roff))
            if reloc_cnt * 4 > img.bss_size:
                raise RuntimeError(f"ns32k reloc table ({reloc_cnt*4}B) exceeds bss_size ({img.bss_size}B)")
            out_path = os.path.join(outdir, "opcode-gym-ns32k-mame.bin")
            with open(out_path, "wb") as f:
                f.write(raw)
            lst_path = os.path.join(outdir, "opcode-gym-ns32k-mame.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            total_ram = len(img.data) + img.bss_size
            print(f"Built {out_path} ({len(raw)} bytes, {reloc_cnt} relocs, total RAM {total_ram} bytes)")
        elif fmt == "pc532":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_NS32K,
                big_endian=False,
            )
            elf_path = os.path.join(outdir, "opcode-gym-ns32k-pc532.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            raw_bin = bytearray(img.data)
            for off in img.relocs32:
                v = struct.unpack_from("<I", raw_bin, off)[0]
                struct.pack_into("<I", raw_bin, off, (v + base_vaddr) & 0xffffffff)
            bin_path = os.path.join(outdir, "opcode-gym-ns32k-pc532.bin")
            with open(bin_path, "wb") as f:
                f.write(raw_bin)
            print(f"Built {elf_path}, {bin_path} ({len(raw_bin)} raw bytes, {len(img.relocs32)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="ns32k",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=False,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-ns32k-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_x86_16(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="x86_16")
    suite_asm, manifest = build_x86_16_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("x86_16", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("mame", "rt/x86_16/rt_mame.S", "mame_split"),
        ("dos",  "rt/x86_16/rt_dos.S",  "mz_exe"),
        ("bios", "rt/x86_16/rt_bios.S", "bios_img"),
    ]
    for name, rt_rel, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = X86_16Assembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()

        entry_ip = img.symbols["_start"]
        if fmt == "mame_split":
            # Flat split image: 64 KiB CS (0x10000) + DS data (0x20000)
            raw = bytes(img.code).ljust(65536, b"\x00") + bytes(img.data)
            out_path = os.path.join(outdir, "opcode-gym-x86_16-mame.bin")
            with open(out_path, "wb") as f:
                f.write(raw)
            lst_path = os.path.join(outdir, "opcode-gym-x86_16-mame.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(
                f"Built {out_path} (CS={len(img.code)}B, DS={len(img.data)}B + "
                f"BSS={img.bss_size}B = {len(img.data)+img.bss_size}B)"
            )
        elif fmt == "mz_exe":
            exe_bytes = build_mz_exe(bytes(img.code), bytes(img.data), img.bss_size, entry_ip)
            out_path = os.path.join(outdir, "opcode-gym-x86_16-dos.exe")
            with open(out_path, "wb") as f:
                f.write(exe_bytes)
            print(f"Built {out_path} ({len(exe_bytes)} bytes MZ .EXE)")
        elif fmt == "bios_img":
            flp_bytes = build_bios_floppy(bytes(img.code), bytes(img.data))
            out_path = os.path.join(outdir, "opcode-gym-x86_16-bios.img")
            with open(out_path, "wb") as f:
                f.write(flp_bytes)
            print(f"Built {out_path} ({len(flp_bytes)} bytes bootable PC floppy)")


def build_sparc(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="sparc")
    suite_asm, manifest = build_sparc_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("sparc", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("linux", "rt/sparc/rt_linux.S",       0x00010000,   "elf32"),
        ("mame",  "rt/sparc/rt_mame.S",        0x00000000,   "mame_rom"),
        ("obp",   "rt/sparc/rt_obp.S",         OBP_LOAD_ADDR, "aout"),
        ("posix", "rt/sparc/rt_posix_entry.S", 0x00000000,   "posix_c"),
    ]
    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = SparcAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()
        entry_off = img.symbols["_start"]

        if fmt == "elf32":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_SPARC,
                big_endian=True,
                page_align=0x10000,
            )
            out_path = os.path.join(outdir, f"opcode-gym-sparc-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-sparc-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "mame_rom":
            if len(img.data) > 131072:
                raise ValueError(f"SPARC MAME PROM image exceeds 128 KiB: {len(img.data)} bytes")
            raw = bytes(img.data).ljust(131072, b"\x00")
            out_path = os.path.join(outdir, "opcode-gym-sparc-mame.bin")
            with open(out_path, "wb") as f:
                f.write(raw)
            lst_path = os.path.join(outdir, "opcode-gym-sparc-mame.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(img.data)}B / 131072B PROM, BSS={img.bss_size}B)")
        elif fmt == "aout":
            aout_bytes = build_sparc_aout(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
            )
            out_path = os.path.join(outdir, "opcode-gym-sparc-obp.aout")
            with open(out_path, "wb") as f:
                f.write(aout_bytes)
            print(f"Built {out_path} ({len(aout_bytes)} bytes Sun a.out OMAGIC)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="sparc",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=True,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-sparc-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_sparc64(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="sparc64")
    suite_asm, manifest = build_sparc64_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("sparc64", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("linux", "rt/sparc64/rt_linux.S",       0x0000000000100000, "elf64"),
        ("posix", "rt/sparc64/rt_posix_entry.S", 0x0000000000000000, "posix_c"),
    ]
    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = SparcAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()
        entry_off = img.symbols["_start"]

        if fmt == "elf64":
            elf_bytes = build_elf64(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs64=img.relocs64,
                symbols=img.symbols,
                machine=EM_SPARCV9,
                big_endian=True,
                relocs32=img.relocs32,
            )
            out_path = os.path.join(outdir, f"opcode-gym-sparc64-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-sparc64-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs64)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="sparc64",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs64,
                ptr_bits=64,
                big_endian=True,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-sparc64-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs64)} relocs)")


def build_m68k(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="m68k")
    suite_asm, manifest = build_m68k_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("m68k", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("linux", "rt/m68k/rt_linux.S",       0x80000000, "elf32"),
        ("posix", "rt/m68k/rt_posix_entry.S", 0x00000000, "posix_c"),
        ("mame",  "rt/m68k/rt_mame.S",        0x00010000, "mame"),
    ]
    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = M68kAssembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()
        entry_off = img.symbols["_start"]

        if fmt == "elf32":
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_68K,
                big_endian=True,
            )
            out_path = os.path.join(outdir, f"opcode-gym-m68k-{name}.elf")
            with open(out_path, "wb") as f:
                f.write(elf_bytes)
            os.chmod(out_path, 0o755)
            lst_path = os.path.join(outdir, f"opcode-gym-m68k-{name}.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            print(f"Built {out_path} ({len(elf_bytes)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="m68k",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=True,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-m68k-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")
        elif fmt == "mame":
            # Save unrelocated flat image + relocs so tools/run.py can load at any board RAM base!
            raw_path = os.path.join(outdir, "opcode-gym-m68k-mame.bin")
            with open(raw_path, "wb") as f:
                f.write(img.data)
            meta_path = os.path.join(outdir, "opcode-gym-m68k-mame.json")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({
                    "entry_offset": entry_off,
                    "bss_size": img.bss_size,
                    "relocs32": img.relocs32,
                }, f)
            lst_path = os.path.join(outdir, "opcode-gym-m68k-mame.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            # Also emit Motorola S-Record linked at 0x00010000 for real MVME / 68k SBC hardware!
            srec_text = build_srec(
                bytes(img.data),
                base_addr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                big_endian=True,
                header_name="opcode-gym-m68k",
            )
            srec_path = os.path.join(outdir, "opcode-gym-m68k-srec.srec")
            with open(srec_path, "w", encoding="utf-8") as f:
                f.write(srec_text)
            print(f"Built {raw_path} + {srec_path} ({len(img.data)} bytes, {len(img.relocs32)} relocs)")


def build_i860(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="i860")
    suite_asm, manifest = build_i860_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("i860", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    targets = [
        ("mame",  "rt/i860/rt_mame.S",        0xfffc0000, "mame"),
        ("posix", "rt/i860/rt_posix_entry.S", 0x00000000, "posix_c"),
    ]
    for name, rt_rel, base_vaddr, fmt in targets:
        rt_src = open(os.path.join(REPO_ROOT, rt_rel), "r", encoding="utf-8").read()
        asm = I860Assembler()
        asm.add_source(rt_src)
        asm.add_source(harness_asm)
        asm.add_source(suite_asm)
        img = asm.assemble()
        entry_off = img.symbols["_start"]

        if fmt == "mame":
            # Relocate all 32-bit data pointers to base_vaddr (0xfffc0000) for MAME shadfgtr RAM
            raw = bytearray(img.data)
            for off in img.relocs32:
                val = struct.unpack_from("<I", raw, off)[0]
                struct.pack_into("<I", raw, off, (val + base_vaddr) & 0xffffffff)
            raw_path = os.path.join(outdir, "opcode-gym-i860-mame.bin")
            with open(raw_path, "wb") as f:
                f.write(raw)
            lst_path = os.path.join(outdir, "opcode-gym-i860-mame.lst")
            with open(lst_path, "w", encoding="utf-8") as f:
                f.write("\n".join(img.listing) + "\n")
            elf_bytes = build_elf32(
                image=bytes(img.data),
                bss_size=img.bss_size,
                base_vaddr=base_vaddr,
                entry_offset=entry_off,
                relocs32=img.relocs32,
                symbols=img.symbols,
                machine=EM_860,
                big_endian=False,
            )
            elf_path = os.path.join(outdir, "opcode-gym-i860-standalone.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            print(f"Built {raw_path} + {elf_path} ({len(raw)} bytes, BSS={img.bss_size}B, {len(img.relocs32)} relocs)")
        elif fmt == "posix_c":
            c_src = emit_posix_c(
                arch="i860",
                image=bytes(img.data),
                bss_size=img.bss_size,
                entry_offset=entry_off,
                relocs=img.relocs32,
                ptr_bits=32,
                big_endian=False,
                rt_posix_template_path=os.path.join(REPO_ROOT, "rt", "posix", "rt_posix.c"),
            )
            out_path = os.path.join(outdir, "opcode-gym-i860-posix.c")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            print(f"Built {out_path} ({len(c_src)} bytes, {len(img.relocs32)} relocs)")


def build_pdp11(outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    harness_asm = compile_file(os.path.join(REPO_ROOT, "core", "harness.c"), arch="pdp11")
    suite_asm, manifest = build_pdp11_suite()

    manifest_path = os.path.join(outdir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    errs = validate_coverage("pdp11", set(manifest["specs"]), set(manifest["ids"]))
    if errs:
        for e in errs:
            print(f"COVERAGE VALIDATION ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)

    rt_src = open(os.path.join(REPO_ROOT, "rt", "pdp11", "rt_standalone.S"), "r", encoding="utf-8").read()
    asm = PDP11Assembler()
    asm.add_source(rt_src)
    asm.add_source(harness_asm)
    asm.add_source(suite_asm)
    base_addr = 0x0200
    img = asm.assemble(base_addr=base_addr)
    total_end = base_addr + len(img.data) + img.bss_size
    if total_end > 0xe000:
        raise RuntimeError(f"PDP-11 image end 0x{total_end:04x} overflows 56 KiB RAM (0xe000)")

    bin_path = os.path.join(outdir, "opcode-gym-pdp11.bin")
    with open(bin_path, "wb") as f:
        f.write(img.data)
    lda_bytes = build_pdp11_lda(bytes(img.data), load_addr=base_addr, entry_addr=base_addr)
    lda_path = os.path.join(outdir, "opcode-gym-pdp11.lda")
    with open(lda_path, "wb") as f:
        f.write(lda_bytes)
    print(
        f"Built {bin_path} + {lda_path} "
        f"({len(img.data)} bytes + BSS={img.bss_size}B -> end=0x{total_end:04x}, {len(img.relocs)} relocs)"
    )


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: tools/build.py <alpha|i860|m68k|m88k|mips|mipsel|ns32k|pdp11|ppc|sparc|sparc64|x86_16|all>")
        return 1
    arch = sys.argv[1]
    if arch == "all":
        build_alpha(os.path.join(REPO_ROOT, "build", "alpha"))
        build_i860(os.path.join(REPO_ROOT, "build", "i860"))
        build_m68k(os.path.join(REPO_ROOT, "build", "m68k"))
        build_m88k(os.path.join(REPO_ROOT, "build", "m88k"))
        build_mips(os.path.join(REPO_ROOT, "build", "mips"), big_endian=True)
        build_mips(os.path.join(REPO_ROOT, "build", "mipsel"), big_endian=False)
        build_ns32k(os.path.join(REPO_ROOT, "build", "ns32k"))
        build_pdp11(os.path.join(REPO_ROOT, "build", "pdp11"))
        build_ppc(os.path.join(REPO_ROOT, "build", "ppc"))
        build_sparc(os.path.join(REPO_ROOT, "build", "sparc"))
        build_sparc64(os.path.join(REPO_ROOT, "build", "sparc64"))
        build_x86_16(os.path.join(REPO_ROOT, "build", "x86_16"))
        return 0
    outdir = os.path.join(REPO_ROOT, "build", arch)
    if arch == "alpha":
        build_alpha(outdir)
        return 0
    if arch == "i860":
        build_i860(outdir)
        return 0
    if arch == "m68k":
        build_m68k(outdir)
        return 0
    if arch == "m88k":
        build_m88k(outdir)
        return 0
    if arch == "mips":
        build_mips(outdir, big_endian=True)
        return 0
    if arch == "mipsel":
        build_mips(outdir, big_endian=False)
        return 0
    if arch == "ns32k":
        build_ns32k(outdir)
        return 0
    if arch == "pdp11":
        build_pdp11(outdir)
        return 0
    if arch == "ppc":
        build_ppc(outdir)
        return 0
    if arch == "sparc":
        build_sparc(outdir)
        return 0
    if arch == "sparc64":
        build_sparc64(outdir)
        return 0
    if arch == "x86_16":
        build_x86_16(outdir)
        return 0
    print(f"unknown architecture: {arch}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
