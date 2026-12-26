#!/usr/bin/env python3
"""
Specification-driven coverage validator and reporter for opcode-gym (MIT License).

Usage:
  python3 tools/coverage.py report <arch>
  python3 tools/coverage.py validate <arch> [--test-ids <json>]
"""

from __future__ import annotations

import json
import os
import sys
import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_coverage(arch: str) -> dict:
    path = os.path.join(REPO_ROOT, "arch", arch, "coverage.yaml")
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def compute_counts(cov: dict) -> dict[str, int]:
    items = cov.get("items", {})
    inst_total = 0
    inst_tested = 0
    behav_total = 0
    behav_tested = 0
    for item in items.values():
        c = item.get("coverage", {})
        is_tested = any(v in ("tested", "partial") for v in c.values())
        if item.get("kind") == "instruction":
            inst_total += 1
            if is_tested:
                inst_tested += 1
        else:
            behav_total += 1
            if is_tested:
                behav_tested += 1
    return {
        "inst_tested": inst_tested,
        "inst_total": inst_total,
        "behav_tested": behav_tested,
        "behav_total": behav_total,
    }


def validate(arch: str, registered_specs: set[str] | None = None, registered_ids: set[str] | None = None) -> list[str]:
    cov = load_coverage(arch)
    items = cov.get("items", {})
    errors: list[str] = []

    valid_vals = {"untested", "partial", "tested", "n/a"}
    for name, item in items.items():
        if item.get("kind") not in ("instruction", "behavior"):
            errors.append(f"{name}: invalid kind {item.get('kind')!r}")
        if item.get("mode") not in ("user", "priv"):
            errors.append(f"{name}: invalid mode {item.get('mode')!r}")
        c = item.get("coverage", {})
        for dim in ("normal", "edge", "trap"):
            if c.get(dim) not in valid_vals:
                errors.append(f"{name}: invalid coverage.{dim}={c.get(dim)!r}")
        tests = item.get("tests", [])
        is_tested = any(c.get(d) in ("tested", "partial") for d in ("normal", "edge", "trap"))
        if is_tested and not tests:
            errors.append(f"{name}: marked tested/partial but tests[] is empty")
        if registered_ids is not None:
            for tid in tests:
                if tid == "cpu.detect":
                    continue
                if not any(r == tid or r.startswith(tid + ".") for r in registered_ids):
                    errors.append(f"{name}: references test id {tid!r} not found in generated suite")

    if registered_specs is not None:
        for sp in sorted(registered_specs):
            if sp not in items:
                errors.append(f"suite references unknown spec item {sp!r} (not in coverage.yaml)")

    return errors


def print_report(arch: str) -> None:
    cov = load_coverage(arch)
    items = cov.get("items", {})
    counts = compute_counts(cov)

    print(f"=== opcode-gym architectural coverage: {arch} ===")
    print(f"Instructions: {counts['inst_tested']}/{counts['inst_total']} covered "
          f"({100 * counts['inst_tested'] // max(1, counts['inst_total'])}%)")
    print(f"Behaviors:    {counts['behav_tested']}/{counts['behav_total']} covered "
          f"({100 * counts['behav_tested'] // max(1, counts['behav_total'])}%)")
    print()

    untested_inst = []
    untested_behav = []
    unverified_hw = []
    for name, item in items.items():
        c = item["coverage"]
        any_cov = any(v in ("tested", "partial") for v in c.values())
        if not any_cov:
            if item["kind"] == "instruction":
                untested_inst.append((name, item))
            else:
                untested_behav.append((name, item))
        elif not item.get("verified_hw"):
            unverified_hw.append(name)

    print("Tested items (normal / edge / trap | hw-verified):")
    for name, item in items.items():
        c = item["coverage"]
        if any(v in ("tested", "partial") for v in c.values()):
            hw = ",".join(item.get("verified_hw", [])) or "emulator-only"
            print(f"  {name:34s}  {c['normal']:8s} {c['edge']:8s} {c['trap']:8s}  [{hw}]")

    print()
    print(f"Not yet tested ({len(untested_inst)} instructions, {len(untested_behav)} behaviors):")
    for name, item in untested_inst + untested_behav:
        note = item.get("notes", "")
        spec = item.get("spec", "")
        print(f"  - {name:34s} ({item['mode']}, {spec}) {note}")

    print()
    print(f"Awaiting real-hardware verification: {len(unverified_hw)} covered items")


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    cmd, arch = sys.argv[1], sys.argv[2]
    if cmd == "report":
        print_report(arch)
        return 0
    if cmd == "validate":
        specs = None
        ids = None
        if len(sys.argv) >= 5 and sys.argv[3] == "--manifest":
            data = json.load(open(sys.argv[4]))
            specs = set(data["specs"])
            ids = set(data["ids"])
        errs = validate(arch, specs, ids)
        if errs:
            for e in errs:
                print(f"COVERAGE ERROR: {e}", file=sys.stderr)
            return 1
        print(f"coverage.yaml validation PASSED for {arch}")
        return 0
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
