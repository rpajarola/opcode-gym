"""
MIPS ECOFF executable emitter for opcode-gym (MIT License).

Directly emits DECstation (little-endian MIPSEL magic 0x0162) and SGI
(big-endian MIPSEB magic 0x0160) ECOFF images suitable for TFTP netbooting
on DECstation 3100 (KN01), DECstation 5000/240 (REX), and SGI Indigo (IP12).
"""

from __future__ import annotations

import struct

ECOFF_MAGIC_MIPSEB = 0x0160
ECOFF_MAGIC_MIPSEL = 0x0162
ECOFF_OMAGIC = 0o407


def build_ecoff(
    image: bytes,
    bss_size: int,
    base_vaddr: int,
    entry_offset: int,
    relocs32: list[int],
    big_endian: bool = False,
) -> bytes:
    """Emit a single-section OMAGIC ECOFF executable with base_vaddr applied."""
    end = ">" if big_endian else "<"
    magic = ECOFF_MAGIC_MIPSEB if big_endian else ECOFF_MAGIC_MIPSEL

    buf = bytearray(image)
    for off in relocs32:
        (val,) = struct.unpack_from(end + "I", buf, off)
        struct.pack_into(end + "I", buf, off, (val + base_vaddr) & 0xffffffff)

    # Pad text/data to 16 bytes
    if len(buf) % 16 != 0:
        buf.extend(b"\x00" * (16 - (len(buf) % 16)))

    text_size = len(buf)
    data_size = 0
    bss_aligned = (bss_size + 15) & ~15

    # Headers: filehdr (20) + aouthdr (56) + 3 scnhdrs (3*40 = 120) = 196 bytes -> pad to 0x100
    scn_data_off = 0x100
    entry = (base_vaddr + entry_offset) & 0xffffffff
    data_start = (base_vaddr + text_size) & 0xffffffff

    # File header (20 bytes): f_magic, f_nscns, f_timdat, f_symptr, f_nsyms, f_opthdr, f_flags
    filehdr = struct.pack(end + "HHIIIHH", magic, 3, 0, 0, 0, 56, 0x0002)

    # Optional a.out header (56 bytes)
    aouthdr = struct.pack(
        end + "HHIIIIIIIIIIIII",
        ECOFF_OMAGIC, 0,
        text_size, data_size, bss_aligned,
        entry,
        base_vaddr & 0xffffffff,
        data_start,
        data_start,
        0, 0, 0, 0, 0, 0,
    )

    def scnhdr(name: bytes, vaddr: int, sz: int, scnptr: int, flags: int) -> bytes:
        nm = name.ljust(8, b"\x00")[:8]
        return nm + struct.pack(end + "IIIIIIHHI", vaddr, vaddr, sz, scnptr, 0, 0, 0, 0, flags)

    s_text = scnhdr(b".text", base_vaddr & 0xffffffff, text_size, scn_data_off, 0x20)
    s_data = scnhdr(b".data", data_start, 0, scn_data_off + text_size, 0x40)
    s_bss = scnhdr(b".bss", data_start, bss_aligned, 0, 0x80)

    out = bytearray()
    out.extend(filehdr)
    out.extend(aouthdr)
    out.extend(s_text)
    out.extend(s_data)
    out.extend(s_bss)
    out.extend(b"\x00" * (scn_data_off - len(out)))
    out.extend(buf)
    return bytes(out)
