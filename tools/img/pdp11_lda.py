"""
DEC PDP-11 Absolute Loader (.lda) binary tape emitter for opcode-gym (MIT License).

Format (DEC-11-UABLA-A-PO / SIMH `load` / M9312 / VTserver):
  Each data block:
    0x01, 0x00, uint16_le(len(chunk) + 6), uint16_le(addr), chunk, checksum
    where (sum(block_bytes) + checksum) & 0xff == 0.
  Final start block (len == 6, empty chunk):
    0x01, 0x00, 0x06, 0x00, uint16_le(entry_addr), checksum.
"""

from __future__ import annotations

import struct


def _lda_block(addr: int, payload: bytes) -> bytes:
    hdr = struct.pack("<BBHH", 1, 0, len(payload) + 6, addr & 0xffff)
    raw = hdr + payload
    cksum = (-sum(raw)) & 0xff
    return raw + bytes([cksum])


def build_pdp11_lda(data: bytes, load_addr: int, entry_addr: int, chunk_size: int = 256) -> bytes:
    out = bytearray()
    for off in range(0, len(data), chunk_size):
        out.extend(_lda_block(load_addr + off, data[off : off + chunk_size]))
    out.extend(_lda_block(entry_addr, b""))
    return bytes(out)
