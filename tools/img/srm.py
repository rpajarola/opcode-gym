"""
Alpha SRM netboot and bootblock disk image emitter for opcode-gym (MIT License).

SRM console boot formats (Alpha Architecture Reference Manual, Part III):
  - Netboot (.net): raw flat image loaded at virtual address 0x20000000 via
    BOOTP/TFTP (e.g. `>>> boot ewa0` on DEC 3000/400 or AXPVME).
  - Disk/CD bootblock (.img): 512-byte sector 0 containing count/start/flags
    at quadwords 60..62 and their 64-bit checksum at quadword 63, followed by
    the 512-byte-padded payload starting at sector 1.
"""

from __future__ import annotations

import struct

SRM_LOAD_ADDR = 0x20000000


def build_srm_raw(
    image: bytes,
    relocs64: list[int],
    base_vaddr: int = SRM_LOAD_ADDR,
) -> bytes:
    """Relocate flat image to SRM load address (0x20000000) for BOOTP/TFTP."""
    buf = bytearray(image)
    for off in relocs64:
        (val,) = struct.unpack_from("<Q", buf, off)
        struct.pack_into("<Q", buf, off, (val + base_vaddr) & 0xffffffffffffffff)
    # Pad to 512-byte sector boundary
    rem = len(buf) % 512
    if rem:
        buf.extend(b"\x00" * (512 - rem))
    return bytes(buf)


def build_srm_bootblock_img(raw_payload: bytes) -> bytes:
    """Wrap a 512-byte-aligned SRM payload with a checksummed SRM sector-0 bootblock."""
    assert len(raw_payload) % 512 == 0
    n_sectors = len(raw_payload) // 512
    bb = bytearray(512)
    label = b"opcode-gym Alpha SRM boot\x00"
    bb[0:len(label)] = label
    # Quadword 60 (+0x1e0): sector count; 61 (+0x1e8): start LBA (1); 62 (+0x1f0): flags (0)
    struct.pack_into("<QQQ", bb, 60 * 8, n_sectors, 1, 0)
    # Quadword 63 (+0x1f8): unsigned 64-bit sum of quadwords 0..62
    csum = 0
    for i in range(63):
        (q,) = struct.unpack_from("<Q", bb, i * 8)
        csum = (csum + q) & 0xffffffffffffffff
    struct.pack_into("<Q", bb, 63 * 8, csum)
    return bytes(bb) + raw_payload
