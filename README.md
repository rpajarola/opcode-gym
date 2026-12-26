# opcode-gym

Cross-architecture CPU instruction set exerciser for **emulators** and **real hardware**.

- **License**: MIT (see [LICENSE](LICENSE))
- **Architecture & design**: see [DESIGN.md](DESIGN.md)
- **Zero external cross-compiler required**: includes a pure-Python C-subset compiler (`tools/minicc`), table-driven ISA assemblers (`tools/asm`), and binary/image emitters (`tools/img`).

## Quick Start

```sh
# 1. Run host unit tests (harness C code under ASan/UBSan + minicc + assembler tests)
python3 tools/test_all.py

# 2. Build Alpha targets (gxemul standalone, gxemul PAL standalone, Linux/QEMU ELF, portable POSIX C)
python3 tools/build.py alpha

# 3. Run Alpha tests in gxemul / qemu-alpha
python3 tools/run.py alpha --gxemul ../gxemul/gxemul --qemu qemu-alpha

# 4. Show architectural coverage report (tested vs untested spec items)
python3 tools/coverage.py report alpha
```

## Target Architectures

| Arch | Status | Target Real Hardware |
|---|---|---|
| Alpha | In progress (Milestone 1) | DEC 3000/400 (EV4), AXPVME |
| m88k | Planned (Milestone 2) | MVME187, MVME188, MVME197 (88110), NCD 88k |
| MIPS | Planned (Milestone 3) | DECstation 3100, SGI Indigo R3000, DECstation 5000/240 |
| PowerPC | Planned (Milestone 3) | IBM 7011-250 (PPC601), PowerMac |
