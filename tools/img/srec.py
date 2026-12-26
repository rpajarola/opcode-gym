"""
Motorola S-Record emitter for opcode-gym (MIT License).

Emits S0 header, S3 32-bit address data records, and S7 32-bit start address
record — directly loadable via Motorola 187-Bug / 188-Bug / 197-Bug (`lo` / `niot`).
"""

from __future__ import annotations

import struct


def _srec_line(rtype: str, payload: bytes) -> str:
    count = len(payload) + 1  # payload + checksum byte
    body = bytes([count]) + payload
    csum = (~sum(body)) & 0xff
    return f"{rtype}{body.hex().upper()}{csum:02X}"


def build_srec(
    image: bytes,
    base_addr: int,
    entry_offset: int,
    relocs32: list[int],
    big_endian: bool = True,
    header_name: str = "opcode-gym",
) -> str:
    end = ">" if big_endian else "<"
    buf = bytearray(image)
    for off in relocs32:
        (val,) = struct.unpack_from(end + "I", buf, off)
        struct.pack_into(end + "I", buf, off, (val + base_addr) & 0xffffffff)

    lines = [_srec_line("S0", b"\x00\x00" + header_name.encode("ascii"))]
    chunk_sz = 32
    for off in range(0, len(buf), chunk_sz):
        chunk = bytes(buf[off:off + chunk_sz])
        addr = (base_addr + off) & 0xffffffff
        lines.append(_srec_line("S3", struct.pack(">I", addr) + chunk))
    entry = (base_addr + entry_offset) & 0xffffffff
    lines.append(_srec_line("S7", struct.pack(">I", entry)))
    return "\n".join(lines) + "\n"
