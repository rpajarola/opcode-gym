"""
Single-file portable POSIX C89/C99 user-mode wrapper emitter (MIT License).

Packages the pre-assembled architecture payload (machine code + data +
relocation table) with rt/posix/rt_posix.c into a single standalone .c file
that can be copied to any Unix/BSD/Linux/AIX/Ultrix/IRIX/OSF1 workstation
and compiled natively with `cc -o opcode-gym opcode-gym-<arch>-posix.c`.
"""

from __future__ import annotations

import os


def emit_posix_c(
    arch: str,
    image: bytes,
    bss_size: int,
    entry_offset: int,
    relocs: list[int],
    ptr_bits: int,
    big_endian: bool,
    rt_posix_template_path: str,
) -> str:
    with open(rt_posix_template_path, "r", encoding="utf-8") as f:
        tmpl = f.read()

    lines = [
        f"/* Auto-generated single-file POSIX user-mode exerciser for {arch} (MIT License). */",
        f"#define OG_PAYLOAD_ARCH \"{arch}\"",
        f"#define OG_PAYLOAD_PTR_BITS {ptr_bits}",
        f"#define OG_PAYLOAD_BIG_ENDIAN {1 if big_endian else 0}",
        f"#define OG_PAYLOAD_DATA_SIZE {len(image)}UL",
        f"#define OG_PAYLOAD_BSS_SIZE {bss_size}UL",
        f"#define OG_PAYLOAD_ENTRY_OFF {entry_offset}UL",
        f"#define OG_PAYLOAD_N_RELOCS {len(relocs)}UL",
        "",
        "static const unsigned char og_payload_bytes[] = {",
    ]
    for i in range(0, len(image), 16):
        chunk = image[i:i+16]
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append("static const unsigned long og_payload_relocs[] = {")
    if relocs:
        for i in range(0, len(relocs), 8):
            chunk = relocs[i:i+8]
            lines.append("    " + ", ".join(f"0x{r:x}UL" for r in chunk) + ",")
    else:
        lines.append("    0UL")
    lines.append("};")
    lines.append("")
    lines.append(tmpl)
    return "\n".join(lines) + "\n"
