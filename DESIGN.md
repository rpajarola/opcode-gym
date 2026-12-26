# opcode-gym Design

`opcode-gym` is an MIT-licensed, cross-architecture CPU instruction set exerciser
designed to run the **same test cases** on both **emulators** (gxemul, MAME, QEMU,
etc.) and **real hardware**, in both **user-mode** (as an OS application) and
**standalone bare-metal** (as a bootable image via PROM/BUG/OpenFirmware/SRM or
emulator test machines).

---

## 1. Design Principles

1. **Zero external cross-compiler required.** The repo includes its own lightweight
   MIT-licensed toolchain in Python 3: a non-optimizing C-subset compiler (`minicc`),
   table-driven per-ISA assemblers (`tools/asm/`), and direct binary image emitters
   (`tools/img/` for ELF32/64, ECOFF, S-Record, raw/SRM, and self-contained POSIX C
   wrappers).
2. **Same tests, two execution modes.** Every test suite links with either a tiny
   standalone runtime (`rt/<arch>/rt_<board>.S`) or a portable user-mode runtime
   (`rt/posix/rt_posix.c` or raw-syscall `rt_linux.S`). A common `rt_trap_try()`
   primitive lets trap-expecting tests run in both modes (hardware exception vectors
   in standalone; POSIX `SA_SIGINFO` signal handlers in user mode).
3. **Variant-aware, not lowest-common-denominator.** Runtime CPU detection populates
   `struct cpu_info` (`arch`, `model`, `mask_rev`, `raw_id[]`, `caps`, `quirks`).
   Tests gate on `caps` and select variant-specific expected values via `quirks`
   overrides.
4. **Hybrid checking: fast verdict + complete failure recording.** On-target
   self-checking gives an immediate `PASS`/`FAIL` verdict over slow serial consoles
   (e.g., 9600-baud real workstations) while emitting complete, self-contained
   `@FAIL` diagnostic records (encoding, inputs, expected, actual, trap frame) for
   any mismatch, plus a `--capture` mode to harvest ground-truth hardware profiles.
5. **Specification-driven coverage tracking.** Every architecture maintains a
   machine-validated `arch/<isa>/coverage.yaml` inventory derived from the
   architecture reference manual, explicitly tracking what is `tested`, `partial`,
   or `untested` across `normal`, `edge`, and `trap` dimensions and which real
   hardware machines have verified each item.
6. **Clean MIT provenance.** All original code is MIT. Any imported BSD-3/ISC
   vectors live under `third_party/` with original headers preserved. ROM POST
   checks are clean-room behavioral tests citing the manual/POST — never copied
   ROM code. No GPLv2-only code is copied.

---

## 2. Four-Layer Architecture

```text
+-----------------------------------------------------------------------+
| Layer 4: Host Tooling & Hardware Profile DB (tools/, profiles/)       |
|   - tools/build.py     build standalone & user-mode targets           |
|   - tools/run.py       run in gxemul/qemu, diff logs, ingest capture  |
|   - tools/coverage.py  validate coverage.yaml & render matrix         |
+-----------------------------------------------------------------------+
| Layer 3: Test Suites & Generators (gen/, arch/<isa>/)                 |
|   - gen/corpus.py      shared int/bit/IEEE-754 operand corpora        |
|   - gen/fpmodel.py     exact Fraction-based IEEE-754 & VAX ref model  |
|   - arch/<isa>/        ISA tests, CPU probes, trap vectors, coverage  |
+-----------------------------------------------------------------------+
| Layer 2: Freestanding Core Harness (core/harness.h, core/harness.c)   |
|   - Written in a clean C11 subset: compiles BOTH with host gcc (for   |
|     unit tests under ASan/UBSan) AND with tools/minicc for all ISAs!  |
|   - Capability gating, hybrid self-check, FNV-1a/CRC64, log formatter |
+-----------------------------------------------------------------------+
| Layer 1: Target Runtime Shims (rt/)                                   |
|   - Standalone: rt_<arch>_gxemul, rt_mvme_bug, rt_dec_prom, rt_ofw... |
|   - User-mode:  rt_posix.c (wraps PIC payload), rt_<arch>_linux.S     |
+-----------------------------------------------------------------------+
```

---

## 3. Runtime Interface (`struct rt_ops`)

Every runtime shim constructs a `struct rt_ops` and calls `og_main(&ops)`:

| Field / Callback | Semantics |
|---|---|
| `putc(uint64_t ch)` | Write one character to console / stdout. |
| `exit(uint64_t code)` | Halt emulator / return to firmware / `_exit(code)`. |
| `detect_cpu(struct cpu_info *info)` | Fill `arch`, `model`, `mask_rev`, `raw_id[4]`, `caps`, `quirks`, `mode`. |
| `trap_try(void (*fn)(void *), void *arg, struct trap_info *out)` | Execute `fn(arg)`. Returns `0` if no trap occurred, or `1` with `out` populated (`kind`, `vector`, `pc`, `addr`, `status`, `extra[2]`). |
| `scratch_ptr` / `scratch_size` | Writable aligned scratch buffer (at least 4 KiB) for load/store, unaligned, and atomic tests. |
| `flags` | `RT_FLAG_CAPTURE` (dump `@REC` records), `RT_FLAG_ALL_FAILS` (do not cap `@FAIL` count per group), `RT_FLAG_PRIVILEGED`. |

---

## 4. Wire & Log Protocol

Every line intended for host parsers starts with `@`, keeping human output clean
while remaining 100% grep- and script-friendly over raw serial logs:

```text
@SUITE opcode-gym v0.1 arch=alpha
@TARGET arch=alpha mode=standalone board=gxemul-testalpha endian=le cpu=21064 mask=0 raw0=0x0000000000000000 raw1=0x0000000000000000 caps=0x0000000000000007 quirks=0x0000000000000003
PASS  int.arith       (512/512) crc=8f12c0a491e307b2
FAIL  fp.ieee         (239/240) crc=9a3f1204c8b102d7
@FAIL group=fp.ieee idx=17 id=muls.underflow spec=alpha.inst.muls op=0x58220c43 in0=0x... in1=0x... exp=0x0000000000000000 got=0x8000000000000000 trap_exp=0 trap_got=0
SKIP  fp.ieee_inf     (needs cap=0x10)
@VERDICT FAIL groups_pass=4 groups_fail=1 groups_skip=1 checks_pass=1823 checks_fail=1
@COVERAGE arch=alpha inst_tested=64 inst_total=138 behav_tested=6 behav_total=28
```

When a trap mismatch occurs, `@FAIL` appends `tvec=0x... tpc=0x... taddr=0x... tstat=0x...`
so unexpected real-hardware trap behavior is fully documented on the first run.

In capture mode (`RT_FLAG_CAPTURE`), each executed check emits:
```text
@REC group=fp.ieee idx=17 id=muls.underflow op=0x58220c43 in0=0x... in1=0x... got=0x... trap=0 tvec=0x0
```

---

## 5. In-Repo Toolchain (`tools/minicc`, `tools/asm`, `tools/img`)

### `tools/minicc/`
A deliberately simple, non-optimizing C-subset compiler in Python:
- **Supported C subset**: `uint64_t`, `int64_t`, `uint32_t`, `int32_t`, `uint8_t`, `char`, `void`, pointers, `struct` definitions, fixed-size arrays, `const`/`static`/`enum`, `if`/`else`, `while`, `for`, `break`, `continue`, `return`, standard integer/bitwise/shift/comparison/logical operators, `sizeof`, `.`/`->`, indexing, direct and indirect function calls.
- **Lowering**: parses to AST → simple 3-address IR → per-ISA backend (`backend_alpha.py`, `backend_m88k.py`, `backend_mips.py`, `backend_ppc.py`). Locals live in fixed stack slots; expressions evaluate using a small set of scratch registers. Readable, deterministic assembly with function labels and comments.
- **Host testability**: because `core/harness.c` is valid standard C11, `make test-host` compiles and runs it under host `gcc -Wall -Wextra -Werror -fsanitize=address,undefined`.

### `tools/asm/`
Table-driven per-ISA assemblers emitting raw machine-code bytes, relocations, symbol tables, and annotated `.lst` listings:
- `tools/asm/alpha.py` — Alpha EV4/EV5/EV6 + 21064 PALmode (`mfpr`/`mtpr`/`hw_ld`/`hw_st`/`hw_rei`), cross-checked bit-for-bit against `alpha-linux-gnu-as` when available.
- `tools/asm/m88k.py` — MC88100 + MC88110 (including XRF & graphics instructions).
- `tools/asm/mips.py` — MIPS I/II/III/IV (LE & BE).
- `tools/asm/ppc.py` — PowerPC 32/64 + PPC601 POWER-bridge instructions.

### `tools/img/`
- `elf.py` — ELF32 & ELF64 (LE & BE) static executables with `.symtab`/`.strtab` so emulator debuggers resolve symbol names.
- `posix_c.py` — emits a single portable C89-clean `opcode-gym-<arch>-posix.c` combining `rt/posix/rt_posix.c` and the pre-assembled PIC payload array.
- `srec.py` — Motorola S-Record emitter (MVME187/188/197-Bug).
- `ecoff.py` — ECOFF emitter (DECstation 3100/5000 PROM TFTP).

---

## 6. Specification-Driven Coverage (`arch/<isa>/coverage.yaml`)

Each architecture defines its complete architectural inventory (instructions +
architectural behaviors/traps/quirks) with manual section references and three
coverage dimensions (`normal`, `edge`, `trap`: `untested` | `partial` | `tested` | `n/a`):

- `tools/coverage.py validate` checks that every listed test ID exists and that
  every registered test references a valid spec item.
- `tools/coverage.py report [arch]` prints the coverage summary, untested items,
  and real-hardware verification status from `profiles/`.

---

## 7. Roadmap

1. **Milestone 0**: Repo skeleton, `DESIGN.md`, `core/harness.c`, `tools/minicc/`, `tools/asm/`, `tools/img/`, `gen/`, `tools/coverage.py`.
2. **Milestone 1 (Alpha)**: Alpha backend + assembler, `rt/alpha/{gxemul,gxemul_pal,linux,posix}`, basic integer/FP/load-store/branch/trap tests + `arch/alpha/coverage.yaml`, verified on host + `qemu-alpha` + `gxemul` (`testalpha` & `testalphapal`), ready for DEC 3000/400 & AXPVME.
3. **Milestone 2 (m88k)**: m88k backend + assembler, `rt/m88k/{gxemul,mvme_bug,posix}`, 88100 vs 88110 detection & tests + `arch/m88k/coverage.yaml`, verified on `gxemul` (`testm88k`) and ready for MVME187/188/197 & NCD 88k.
4. **Milestone 3 (MIPS & PowerPC)**: MIPS (LE+BE, R2000/R3000/R4k, `dec_prom`, `sgi_arcs`) and PowerPC (PPC601 + classic PPC, `ofw`), verified on `gxemul` and real hardware (DECstation 3100/5000, SGI Indigo, IBM 7011-250, PowerMac).
