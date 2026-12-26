#!/usr/bin/env python3
"""
Master test runner for opcode-gym (MIT License).

Runs:
  1. Host unit test of core/harness.c under gcc -Wall -Wextra -Werror + ASan/UBSan
  2. Alpha assembler bit-for-bit cross-check against GNU alpha-linux-gnu-as
  3. Build of all Alpha targets (validates arch/alpha/coverage.yaml)
  4. Execution on gxemul (if available) and qemu-alpha cross-check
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
    step("Build Alpha targets & validate coverage.yaml", [sys.executable, "tools/build.py", "alpha"])
    step("Run Alpha tests on emulators", [sys.executable, "tools/run.py", "alpha"])
    step("Coverage report (alpha)", [sys.executable, "tools/coverage.py", "report", "alpha"])
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
