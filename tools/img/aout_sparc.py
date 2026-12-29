"""
Sun SPARC a.out (OMAGIC 0x01030107, 32-byte header) emitter for real
Sun4 / Sun4c / Sun4m OpenBoot PROM standalone netboot (`ok boot net`)
(MIT License).
"""

from __future__ import annotations

import struct

OBP_LOAD_ADDR = 0x00004000


def build_sparc_aout(
    image: bytes,
    bss_size: int,
    base_vaddr: int = OBP_LOAD_ADDR,
    entry_offset: int = 0,
    relocs32: list[int] | None = None,
) -> bytes:
    """Emit a Sun SPARC a.out OMAGIC executable loaded by OpenBoot PROM at 0x4000."""
    buf = bytearray(image)
    if relocs32:
        for off in relocs32:
            (val,) = struct.unpack_from(">I", buf, off)
            struct.pack_into(">I", buf, off, (val + base_vaddr) & 0xffffffff)
    # Pad text+data to 4-byte multiple
    while len(buf) & 3:
        buf.append(0)
    # Sun SPARC a.out header (32 bytes, big-endian):
    #   a_magic  = 0x01030107 (M_SPARC=3, OMAGIC=0x0107, dynamic=0, toolver=1)
    #   a_text   = len(buf)
    #   a_data   = 0
    #   a_bss    = bss_size
    #   a_syms   = 0
    #   a_entry  = base_vaddr + entry_offset
    #   a_trsize = 0
    #   a_drsize = 0
    hdr = struct.pack(
        ">IIIIIIII",
        0x01030107,
        len(buf),
        0,
        bss_size,
        0,
        (base_vaddr + entry_offset) & 0xffffffff,
        0,
        0,
    )
    return hdr + bytes(buf)
