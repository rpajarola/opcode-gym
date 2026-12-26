# opcode-gym

Cross-architecture CPU instruction set exerciser for **emulators** and **real hardware**.

- **License**: MIT (see [LICENSE](LICENSE))
- **Architecture & design**: see [DESIGN.md](DESIGN.md)
- **Zero external cross-compiler required**: includes a pure-Python C-subset compiler (`tools/minicc`), table-driven ISA assemblers (`tools/asm`), and binary/image emitters (`tools/img`).

## Quick Start

```sh
# 1. Run full test & verification suite (host ASan/UBSan + build + emulators + coverage)
python3 tools/test_all.py

# 2. Build all targets (Alpha + m88k)
python3 tools/build.py all

# 3. Run in gxemul / qemu
python3 tools/run.py all --gxemul ../gxemul/gxemul --qemu qemu-alpha

# 4. Show architectural coverage reports (tested vs untested spec items)
python3 tools/coverage.py report alpha
python3 tools/coverage.py report m88k
```

## Running on Real Hardware

- **Alpha (DEC 3000/400, AXPVME)**:
  - **Standalone (SRM)**: BOOTP/TFTP netboot `build/alpha/opcode-gym-alpha-srm.net` (`>>> boot ewa0`) or write `build/alpha/opcode-gym-alpha-srm.img` to a bootable disk/CD.
  - **User-mode (NetBSD/OpenBSD/Linux/OSF1)**: copy `build/alpha/opcode-gym-alpha-posix.c` and run `cc -o opcode-gym opcode-gym-alpha-posix.c && ./opcode-gym`.
- **Motorola 88k (MVME187, MVME188, MVME197, NCD 88k)**:
  - **Standalone (187/188/197-Bug)**: download `build/m88k/opcode-gym-m88k-mvme.srec` via serial/TFTP (`lo` / `niot` + `nbo`) and run `g 20000`.
  - **User-mode (OpenBSD/mvme88k, SysV/88)**: copy `build/m88k/opcode-gym-m88k-posix.c` and run `cc -o opcode-gym opcode-gym-m88k-posix.c && ./opcode-gym`.

## Target Architectures

| Arch | Status | Standalone Targets | Target Real Hardware |
|---|---|---|---|
| Alpha | Milestone 1 done | `gxemul`, `gxemul-pal`, `srm` (`.net`/`.img`/`.elf`), `linux`, `posix.c` | DEC 3000/400 (EV4), AXPVME |
| m88k | Milestone 2 done | `gxemul`, `mvme` (`.srec`/`.elf`), `posix.c` | MVME187, MVME188, MVME197 (88110), NCD 88k |
| MIPS | Planned (Milestone 3) | `gxemul`, `dec_prom` (ECOFF), `sgi_arcs`, `posix.c` | DECstation 3100, SGI Indigo R3000, DECstation 5000/240 |
| PowerPC | Planned (Milestone 3) | `gxemul`, `ofw`, RS/6000, `posix.c` | IBM 7011-250 (PPC601), PowerMac |
