#!/usr/bin/env python3
"""
Master test runner for opcode-gym (MIT License).

Runs:
  1. Host unit test of core/harness.c under gcc -Wall -Wextra -Werror + ASan/UBSan
  2. Alpha assembler bit-for-bit cross-check against GNU alpha-linux-gnu-as
  3. Build of all Alpha & m88k targets (validates coverage.yaml for each)
  4. Syntax/warning check of generated single-file POSIX C wrappers
  5. Execution on gxemul and qemu-alpha cross-check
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
    step("Build Alpha & m88k targets & validate coverage.yaml", [sys.executable, "tools/build.py", "all"])
    step(
        "Syntax-check generated POSIX C wrappers",
        [
            "sh", "-c",
            "gcc -std=c99 -D_POSIX_C_SOURCE=200809L -fsyntax-only -Wall -Wextra -Werror build/alpha/opcode-gym-alpha-posix.c && "
            "gcc -std=c99 -D_POSIX_C_SOURCE=200809L -fsyntax-only -Wall -Wextra -Werror build/m88k/opcode-gym-m88k-posix.c",
        ],
    )
    step("Run Alpha & m88k tests on emulators", [sys.executable, "tools/run.py", "all"])
    step("Coverage report (alpha)", [sys.executable, "tools/coverage.py", "report", "alpha"])
    step("Coverage report (m88k)", [sys.executable, "tools/coverage.py", "report", "m88k"])
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
