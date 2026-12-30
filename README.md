# opcode-gym

Cross-architecture CPU instruction set exerciser for **emulators** and **real hardware**.

- **License**: MIT (see [LICENSE](LICENSE))
- **Architecture & design**: see [DESIGN.md](DESIGN.md)
- **Zero external cross-compiler required**: includes a pure-Python C-subset compiler (`tools/minicc`), table-driven ISA assemblers (`tools/asm`), and binary/image emitters (`tools/img`).

## Quick Start

```sh
# 1. Run full test & verification suite (host ASan/UBSan + build + emulators + coverage)
python3 tools/test_all.py

# 2. Build all targets (Alpha + i860 + m68k + m88k + MIPS BE/LE + NS32000 + PDP-11 + PowerPC/POWER + SPARC + 16-bit x86)
python3 tools/build.py all

# 3. Run in gxemul / qemu / lemu / mame
python3 tools/run.py all --gxemul ../gxemul/gxemul --qemu qemu-alpha

# 4. Show architectural coverage reports (tested vs untested spec items)
python3 tools/coverage.py report alpha
python3 tools/coverage.py report i860
python3 tools/coverage.py report m68k
python3 tools/coverage.py report m88k
python3 tools/coverage.py report mips
python3 tools/coverage.py report ns32k
python3 tools/coverage.py report pdp11
python3 tools/coverage.py report ppc
python3 tools/coverage.py report sparc
python3 tools/coverage.py report sparc64
python3 tools/coverage.py report x86_16
```

## Running on Real Hardware

- **Alpha (DEC 3000/400, AXPVME)**:
  - **Standalone (SRM)**: BOOTP/TFTP netboot `build/alpha/opcode-gym-alpha-srm.net` (`>>> boot ewa0`) or write `build/alpha/opcode-gym-alpha-srm.img` to a bootable disk/CD.
  - **User-mode (NetBSD/OpenBSD/Linux/OSF1)**: copy `build/alpha/opcode-gym-alpha-posix.c` and run `cc -o opcode-gym opcode-gym-alpha-posix.c && ./opcode-gym`.
- **Intel i860 (80860XR / 80860XP)**:
  - **Standalone (`opcode-gym-i860-mame.bin` / `opcode-gym-i860-standalone.elf`)**: ELF32 (`EM_860=7`) and flat binary linked at `0xfffc0000` with live trap trampoline at `0xffffff00` (tests Core ALU, Shifts/SHRD, `fld.q`/`fst.q`++/`pfld`, `bc.t`/`bnc.t` annul & `bla`/`LCC`, scalar & pipelined IEEE-754 FPU, Dual-Op `pfam`/`pfsm`, 3D Graphics `fzchks`/`fzchkl`/`faddp`/`faddz`/`form`/`pst.d`, Dual-Instruction Mode `d.`, `EPSR.BE` big-endian data mode, SMC, and IT/DAT/FT traps).
  - **Headless MAME (`shadfgtr`)**: `python3 tools/run.py i860` boots `build/i860/opcode-gym-i860-mame.bin` on MAME's `:vid_0` Intel i860XR @ 20 MHz without copyrighted ROMs.
  - **User-mode (SVR4/i860, Stardent, iPSC/860, NeXTdimension)**: copy `build/i860/opcode-gym-i860-posix.c` and run `cc -o opcode-gym opcode-gym-i860-posix.c && ./opcode-gym`.
- **Motorola 68000 family (MC68000 / 68010 / 68020 / 68030 / 68040 / 68060 + MC68881 / MC68882 / 68040 FPU)**:
  - **Standalone S-Record (`opcode-gym-m68k-srec.srec`)**: Motorola S-Record linked at `0x00010000` (entry `0x00010400`) for MVME147/MVME162/MVME167 Bug monitors or 68k SBCs.
  - **Headless MAME (`68ksbc`, `next`, `mvme162`)**: `python3 tools/run.py m68k` runs `build/m68k/opcode-gym-m68k-mame.bin` in full Supervisor Mode across MC68000, MC68030+68882, and MC68040 (testing `VBR`/`MOVEC`, `MOVE SR` 68000 vs 68010+ user-mode rule, `MOVE USP`, Privilege Violation vec 8, Trace `T1` vec 9, odd-word Address Error vec 3).
  - **Linux / POSIX**: run `build/m68k/opcode-gym-m68k-linux.elf` on `qemu-m68k` (`m68000`..`m68060`), or compile `build/m68k/opcode-gym-m68k-posix.c` natively on Linux/m68k, NetBSD/m68k, OpenBSD, SunOS 3/4, A/UX, or NeXTSTEP.
- **Motorola 88k (MVME187, MVME188, MVME197, NCD 88k)**:
  - **Standalone (187/188/197-Bug)**: download `build/m88k/opcode-gym-m88k-mvme.srec` via serial/TFTP (`lo` / `niot` + `nbo`) and run `g 20000`.
  - **User-mode (OpenBSD/mvme88k, SysV/88)**: copy `build/m88k/opcode-gym-m88k-posix.c` and run `cc -o opcode-gym opcode-gym-m88k-posix.c && ./opcode-gym`.
- **MIPS (DECstation 3100, DECstation 5000/240, SGI Indigo R3000)**:
  - **Standalone (DECstation 3100 / 5000 KN01/KN03 PROM)**: TFTP-boot `build/mipsel/opcode-gym-mipsel-dec-prom.ecoff` (`>> boot -f tftp()opcode-gym-mipsel-dec-prom.ecoff`).
  - **User-mode (IRIX, Ultrix, NetBSD/pmax, NetBSD/sgimips, Linux/MIPS)**: copy `build/mips/opcode-gym-mips-posix.c` (BE) or `build/mipsel/opcode-gym-mipsel-posix.c` (LE) and run `cc -o opcode-gym opcode-gym-*-posix.c && ./opcode-gym`.
- **NS32000 (NS32016 / NS32032 / NS32532 + NS32081 / NS32381)**:
  - **Standalone (PC532)**: load `build/ns32k/opcode-gym-ns32k-pc532.bin` (or `.elf`) at `0x00008000` (outputs to SCN2681 DUART Ch.0 at `0x28000000`).
  - **Headless MAME (`db32016`, `ceres1`, `pc532`)**: `python3 tools/run.py ns32k` runs the self-relocating PIC image `build/ns32k/opcode-gym-ns32k-mame.bin` across all 3 NS32k generations without copyrighted ROMs.
  - **User-mode (NetBSD/pc532, Genix, Sequent)**: copy `build/ns32k/opcode-gym-ns32k-posix.c` and run `cc -o opcode-gym opcode-gym-ns32k-posix.c && ./opcode-gym`.
- **DEC PDP-11 (11/20 through J-11 11/94, LSI-11, T-11, K1801VM1/VM2)**:
  - **Standalone (`opcode-gym-pdp11.lda` / `opcode-gym-pdp11.bin`)**: DEC Absolute Loader `.lda` tape and flat binary linked at `0x0200` (octal `001000`, < 32 KiB total RAM footprint using pure 11/20 Direct-Threaded harness code), outputs to standard DEC DL11 console (`177564`/`177566`) on real PDP-11s and OpenSIMH (`load opcode-gym-pdp11.lda; go`). Auto-probes LEIS, MARK, EIS, MXPS, MFPT, SPL, FIS, FP11, odd-address trap, and Appendix B family quirks.
  - **OpenSIMH & Headless MAME**: `python3 tools/run.py pdp11` runs `opcode-gym-pdp11.lda` across 6 OpenSIMH PDP-11 generations (`11/20`, `11/03+EIS+FIS`, `11/40+FIS`, `11/45+FPP`, `11/23` F-11, `11/73` J-11 — all 100% PASS) plus MAME `pdp11ub` (DEC T11) and `uknc` (`K1801VM2`).
- **POWER / PowerPC (RS/6000 POWER1/POWER2, IBM 7011-250 PPC601, PowerMac)**:
  - **Standalone (PowerMac / CHRP / PReP OpenFirmware)**: boot `build/ppc/opcode-gym-ppc-ofw.elf` from OpenFirmware (`boot enet:,opcode-gym-ppc-ofw.elf` or `boot hd:,opcode-gym-ppc-ofw.elf`).
  - **User-mode (AIX on RS/6000 POWER1/POWER2/PPC601, Mac OS X / NetBSD / OpenBSD / Linux/ppc)**: copy `build/ppc/opcode-gym-ppc-posix.c` and run `cc -o opcode-gym opcode-gym-ppc-posix.c && ./opcode-gym` (uses POWER/PowerPC Common Mode and auto-probes POWER1/POWER2/PPC601/classic PowerPC via `SIGILL`).
- **SPARC (V7, SPARClite, V8 / MicroSPARC / SuperSPARC / LEON3, UltraSPARC V8+ / VIS 1+2 / Quad) & Native 64-bit SPARC V9 (`sparc64`)**:
  - **Standalone OpenBoot PROM (`opcode-gym-sparc-obp.aout`)**: Sun `a.out` OMAGIC (`0x01030107`, load address `0x4000`) for netbooting real SPARCstation 1/1+/2/IPC/IPX/Classic/LX/5/10/20 (`ok boot net`).
  - **Headless MAME (`sun4_60`)**: `python3 tools/run.py sparc` boots `build/sparc/opcode-gym-sparc-mame.bin` directly in bare-metal SPARCstation 1 Supervisor Mode (Sun4c MMU, `TBR`, hardware `WIM` window overflow/underflow handlers, `ASI` space).
  - **32-bit & 64-bit Linux / POSIX**: run `opcode-gym-sparc-linux.elf` on `qemu-sparc` (V7/MicroSPARC/SuperSPARC/LEON3) & `qemu-sparc32plus` (V8+/VIS1+2/Quad), or `opcode-gym-sparc64-linux.elf` on `qemu-sparc64` (UltraSPARC I/III/T1, Fujitsu SPARC64 V); or compile `opcode-gym-sparc-posix.c` / `opcode-gym-sparc64-posix.c` natively on SunOS 4 / Solaris / NetBSD / OpenBSD / Linux.
- **16-bit x86 (Intel 8086/8088, 80186/80188, NEC V20/V30, Intel 80286 Real & Protected Mode, Intel 8087/80287)**:
  - **MS-DOS (`opcode-gym-x86_16-dos.exe`)**: copy and run on any DOS PC (auto-detects CPU generation, quirks, and 8087/80287 FPU; outputs via DOS `INT 21h`).
  - **Standalone PC BIOS floppy (`opcode-gym-x86_16-bios.img`)**: write the 1.44 MB image to a floppy (or USB/Gotek) and boot any PC/XT/AT directly (outputs to COM1 9600-8N1 and CGA/VGA text screen, including full 80286 Protected Mode tests!).
  - **Headless MAME (`ibm5150`, `m24`, `clxvme186`, `comdesk`, `at`)**: `python3 tools/run.py x86_16` runs `build/x86_16/opcode-gym-x86_16-mame.bin` across all five 16-bit x86 generations (8088, 8086+8087, 80186, NEC V30, and 80286 Real + Protected Mode) without copyrighted ROMs.

## Target Architectures

| Arch | Status | Targets | Target Real Hardware |
|---|---|---|---|
| Alpha | Milestone 1 done | `gxemul`, `gxemul-pal`, `srm` (`.net`/`.img`/`.elf`), `linux`, `posix.c` | DEC 3000/400 (EV4), AXPVME |
| Intel i860 (`i860`) | Done | `mame` (`shadfgtr` `.bin`), `standalone.elf` (`EM_860`), `posix.c` | Intel 80860XR, 80860XP (NeXTdimension, iPSC/860, Stardent, SGI RealityEngine, Oki Station 7300) |
| Motorola 68k (`m68k`) | Done | `linux` (ELF32 `EM_68K`), `mame` (`68ksbc`/`next`/`mvme162`), `srec`, `posix.c` | MC68000, MC68010, MC68020/030 + 68881/68882, MC68040, MC68060 (Sun-3, NeXT, MVME147/162, Amiga, Mac, Atari) |
| m88k | Milestone 2 done | `gxemul`, `mvme` (`.srec`/`.elf`), `posix.c` | MVME187, MVME188, MVME197 (88110), NCD 88k |
| MIPS (BE & LE) | Milestone 3 done | `gxemul`, `malta32/64`, `dec-prom` (`.ecoff`/`.elf`), `linux`, `posix.c` | DECstation 3100 (R2000), SGI Indigo (R3000), DECstation 5000/240 |
| NS32000 | Done | `mame` (PIC `.bin` for `db32016`/`ceres1`/`pc532`), `pc532` (`.bin`/`.elf`), `posix.c` | DB32016 (NS32016), Ceres-1 (NS32032), PC532 (NS32532+NS32381) |
| DEC PDP-11 (`pdp11`) | Done | `.lda` (DEC Absolute Loader), `.bin` (DL11 console), `mame` (`pdp11ub` T11, `uknc` K1801VM2) | PDP-11/03..11/94, LSI-11, T-11, F-11, J-11, Elektronika BK/UKNC (32+ KiB RAM) |
| POWER / PowerPC | Done | `gxemul`, `prep`, `ofw`, `linux`, `posix.c` | IBM RS/6000 (POWER1/POWER2), IBM 7011-250 (PPC601), PowerMac |
| SPARC (V7/SPARClite/V8/LEON3/V8+) | Done | `linux` (ELF32), `mame` (`sun4_60` PROM), `obp` (Sun `a.out`), `posix.c` | Sun4/4c/4m SPARCstation, SPARClite, LEON3, UltraSPARC (V8+) |
| SPARC64 (Native V9 LP64 + VIS 1/2 + Quad) | Done | `linux` (ELF64 `EM_SPARCV9`), `posix.c` | UltraSPARC I/II/III/IV/T1/T2, Fujitsu SPARC64 |
| 16-bit x86 (`x86_16`) | Done | `mame` (`ibm5150`/`m24`/`clxvme186`/`comdesk`/`at`), `dos.exe` (MZ), `bios.img` (1.44 MB floppy) | IBM PC/XT (8088/8086+8087), 80186, NEC V20/V30, IBM PC/AT (80286 Real + Protected Mode) |
