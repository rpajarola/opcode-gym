#!/usr/bin/env python3
"""
Master test runner for opcode-gym (MIT License).

Runs:
  1. Host unit test of core/harness.c under gcc -Wall -Wextra -Werror + ASan/UBSan
  2. Alpha assembler bit-for-bit cross-check against GNU alpha-linux-gnu-as
  3. Build of all Alpha, m88k, MIPS (BE & LE), and PowerPC targets + coverage.yaml validation
  4. Syntax/warning check of all 5 generated single-file POSIX C wrappers
  5. Execution on gxemul and QEMU emulators
  6. Architectural coverage reports
"""

from __future__ import annotations

import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def step(title: str, cmd: list[str], env: dict[str, str] | None = None) -> None:
    print(f"\n>>> {title}")
    p = subprocess.run(cmd, cwd=REPO_ROOT, env=env)
    if p.returncode != 0:
        raise SystemExit(p.returncode)


def main() -> int:
    os.makedirs(os.path.join(REPO_ROOT, "build", "host"), exist_ok=True)
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"

    step(
        "Build host harness unit test (ASan/UBSan + -Werror)",
        [
            "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-Icore",
            "core/harness.c", "test/test_harness_host.c",
            "-o", "build/host/test_harness",
        ],
    )
    step("Run host harness unit test", ["./build/host/test_harness"], env=env)
    step("Cross-check Alpha assembler against GNU as", [sys.executable, "test/test_asm_alpha.py"])
    step("Verify Intel i860 assembler against PRM App. B vectors", [sys.executable, "test/test_asm_i860.py"])
    step("Verify NS32000 assembler against NSC manual vectors", [sys.executable, "test/test_asm_ns32k.py"])
    step("Verify DEC PDP-11 assembler against EB-23657-18 vectors", [sys.executable, "test/test_asm_pdp11.py"])
    step("Cross-check 16-bit x86 assembler against GNU as", [sys.executable, "test/test_asm_x86_16.py"])
    step("Verify SPARC assembler against V7/V8/V9 manual vectors", [sys.executable, "test/test_asm_sparc.py"])
    step("Verify M68k assembler against M68000PRM manual vectors", [sys.executable, "test/test_asm_m68k.py"])
    step("Build all targets (alpha, i860, m68k, m88k, mips, mipsel, ns32k, pdp11, ppc, sparc, sparc64, x86_16) & validate coverage.yaml",
         [sys.executable, "tools/build.py", "all"])
    step(
        "Syntax-check all 10 generated POSIX C wrappers",
        [
            "sh", "-c",
            " && ".join(
                f"gcc -std=c99 -D_POSIX_C_SOURCE=200809L -fsyntax-only -Wall -Wextra -Werror {p}"
                for p in [
                    "build/alpha/opcode-gym-alpha-posix.c",
                    "build/i860/opcode-gym-i860-posix.c",
                    "build/m68k/opcode-gym-m68k-posix.c",
                    "build/m88k/opcode-gym-m88k-posix.c",
                    "build/mips/opcode-gym-mips-posix.c",
                    "build/mipsel/opcode-gym-mipsel-posix.c",
                    "build/ns32k/opcode-gym-ns32k-posix.c",
                    "build/ppc/opcode-gym-ppc-posix.c",
                    "build/sparc/opcode-gym-sparc-posix.c",
                    "build/sparc64/opcode-gym-sparc64-posix.c",
                ]
            ),
        ],
    )
    step("Run all architectures on emulators", [sys.executable, "tools/run.py", "all"])
    for arch in ("alpha", "i860", "m68k", "m88k", "mips", "ns32k", "pdp11", "ppc", "sparc", "sparc64", "x86_16"):
        step(f"Coverage report ({arch})", [sys.executable, "tools/coverage.py", "report", arch])
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
