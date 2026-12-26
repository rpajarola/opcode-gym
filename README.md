# opcode-gym

Cross-architecture CPU instruction set exerciser for **emulators** and **real hardware**.

- **License**: MIT (see [LICENSE](LICENSE))
- **Architecture & design**: see [DESIGN.md](DESIGN.md)
- **Zero external cross-compiler required**: includes a pure-Python C-subset compiler (`tools/minicc`), table-driven ISA assemblers (`tools/asm`), and binary/image emitters (`tools/img`).

## Quick Start

```sh
# 1. Run full test & verification suite (host ASan/UBSan + build + emulators + coverage)
python3 tools/test_all.py

# 2. Build all targets (Alpha + m88k + MIPS BE/LE + PowerPC)
python3 tools/build.py all

# 3. Run in gxemul / qemu
python3 tools/run.py all --gxemul ../gxemul/gxemul --qemu qemu-alpha

# 4. Show architectural coverage reports (tested vs untested spec items)
python3 tools/coverage.py report alpha
python3 tools/coverage.py report m88k
python3 tools/coverage.py report mips
python3 tools/coverage.py report ppc
```

## Running on Real Hardware

- **Alpha (DEC 3000/400, AXPVME)**:
  - **Standalone (SRM)**: BOOTP/TFTP netboot `build/alpha/opcode-gym-alpha-srm.net` (`>>> boot ewa0`) or write `build/alpha/opcode-gym-alpha-srm.img` to a bootable disk/CD.
  - **User-mode (NetBSD/OpenBSD/Linux/OSF1)**: copy `build/alpha/opcode-gym-alpha-posix.c` and run `cc -o opcode-gym opcode-gym-alpha-posix.c && ./opcode-gym`.
- **Motorola 88k (MVME187, MVME188, MVME197, NCD 88k)**:
  - **Standalone (187/188/197-Bug)**: download `build/m88k/opcode-gym-m88k-mvme.srec` via serial/TFTP (`lo` / `niot` + `nbo`) and run `g 20000`.
  - **User-mode (OpenBSD/mvme88k, SysV/88)**: copy `build/m88k/opcode-gym-m88k-posix.c` and run `cc -o opcode-gym opcode-gym-m88k-posix.c && ./opcode-gym`.
- **MIPS (DECstation 3100, DECstation 5000/240, SGI Indigo R3000)**:
  - **Standalone (DECstation 3100 / 5000 KN01/KN03 PROM)**: TFTP-boot `build/mipsel/opcode-gym-mipsel-dec-prom.ecoff` (`>> boot -f tftp()opcode-gym-mipsel-dec-prom.ecoff`).
  - **User-mode (IRIX, Ultrix, NetBSD/pmax, NetBSD/sgimips, Linux/MIPS)**: copy `build/mips/opcode-gym-mips-posix.c` (BE) or `build/mipsel/opcode-gym-mipsel-posix.c` (LE) and run `cc -o opcode-gym opcode-gym-*-posix.c && ./opcode-gym`.
- **PowerPC (IBM 7011-250 PPC601, PowerMac)**:
  - **Standalone (PowerMac / CHRP / PReP OpenFirmware)**: boot `build/ppc/opcode-gym-ppc-ofw.elf` from OpenFirmware (`boot enet:,opcode-gym-ppc-ofw.elf` or `boot hd:,opcode-gym-ppc-ofw.elf`).
  - **User-mode (AIX on IBM 7011-250 PPC601, Mac OS X / NetBSD / OpenBSD / Linux/ppc)**: copy `build/ppc/opcode-gym-ppc-posix.c` and run `cc -o opcode-gym opcode-gym-ppc-posix.c && ./opcode-gym` (automatically probes PPC601 `MQ` register via `SIGILL` handler).

## Target Architectures

| Arch | Status | Targets | Target Real Hardware |
|---|---|---|---|
| Alpha | Milestone 1 done | `gxemul`, `gxemul-pal`, `srm` (`.net`/`.img`/`.elf`), `linux`, `posix.c` | DEC 3000/400 (EV4), AXPVME |
| m88k | Milestone 2 done | `gxemul`, `mvme` (`.srec`/`.elf`), `posix.c` | MVME187, MVME188, MVME197 (88110), NCD 88k |
| MIPS (BE & LE) | Milestone 3 done | `gxemul`, `dec-prom` (`.ecoff`/`.elf`), `linux`, `posix.c` | DECstation 3100 (R2000), SGI Indigo (R3000), DECstation 5000/240 |
| PowerPC | Milestone 3 done | `gxemul`, `ofw`, `linux`, `posix.c` | IBM 7011-250 (PPC601), PowerMac |
