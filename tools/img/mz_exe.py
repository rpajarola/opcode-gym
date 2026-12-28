"""
MS-DOS MZ .EXE and bootable PC BIOS disk image emitters for opcode-gym (MIT License).
"""

from __future__ import annotations

import struct


def build_mz_exe(code: bytes, data: bytes, bss_size: int, entry_ip: int = 0) -> bytes:
    """
    Emit a standard MS-DOS MZ .EXE with split Small-Model segments:
      - CS = load_seg + 0         (code padded to 16-byte paragraph boundary)
      - DS = ES = SS = load_seg + data_para
      - SP = 0xFFFE
    Zero relocation entries needed because CS/SS are relative to load_seg and
    _start computes DS = SS natively!
    """
    code_padded_len = (len(code) + 15) & ~15
    code_padded = code + b"\x00" * (code_padded_len - len(code))
    data_para = code_padded_len >> 4

    payload = code_padded + data
    hdr_paras = 2  # 32-byte MZ header
    hdr_bytes = hdr_paras * 16
    total_bytes = hdr_bytes + len(payload)
    pages = (total_bytes + 511) // 512
    last_page = total_bytes % 512

    # Minimum extra paragraphs beyond payload for BSS + stack up to 64 KiB DS
    ds_needed = max(65536 - len(data), bss_size + 4096)
    min_extra_paras = (ds_needed + 15) >> 4
    max_extra_paras = 0xffff

    hdr = struct.pack(
        "<2sHHHHHHHHHHHHH",
        b"MZ",
        last_page,          # e_cblp
        pages,              # e_cp
        0,                  # e_crlc (0 relocations)
        hdr_paras,          # e_cparhdr
        min_extra_paras,    # e_minalloc
        max_extra_paras,    # e_maxalloc
        data_para,          # e_ss (initial SS relative to load_seg -> DS!)
        0xfffe,             # e_sp
        0,                  # e_csum
        entry_ip & 0xffff,  # e_ip
        0,                  # e_cs (relative to load_seg)
        0x1c,               # e_lfarlc
        0,                  # e_ovno
    )
    hdr = hdr.ljust(hdr_bytes, b"\x00")
    return hdr + payload


def build_bios_floppy(code: bytes, data: bytes) -> bytes:
    """
    Emit a bootable 1.44 MB PC floppy image (CHS 80/2/18, 512B sectors).
    Sector 1 (0x7C00): BIOS boot sector loads code sectors to 0x1000:0000 and
    data sectors to 0x2000:0000 via INT 13h AH=02h, then jumps to 0x1000:0000.
    """
    code_secs = (len(code) + 511) // 512
    data_secs = (len(data) + 511) // 512
    if code_secs > 128 or data_secs > 128:
        raise ValueError("x86_16 image exceeds 64 KiB per segment")

    # Assemble tiny 8086 boot sector using our own x86_16 assembler
    from tools.asm.x86_16 import X86_16Assembler

    boot_src = f"""
.text
	cli
	xor	ax, ax
	mov	ds, ax
	mov	ss, ax
	mov	sp, 0x7c00
	sti
	mov	[0x7dfe], dl		/* save boot drive */

	/* Load code_secs ({code_secs}) starting at LBA 1 into 0x1000:0000 */
	mov	ax, 0x1000
	mov	es, ax
	xor	bx, bx
	mov	si, 1			/* LBA = 1 */
	mov	cx, {code_secs}
	call	read_loop

	/* Load data_secs ({data_secs}) immediately after into 0x2000:0000 */
	mov	ax, 0x2000
	mov	es, ax
	xor	bx, bx
	mov	cx, {data_secs}
	call	read_loop

	jmp	0x1000:0x0000

/* Read CX sectors starting at LBA SI into ES:BX (18 spt, 2 heads) */
read_loop:
	push	cx
	mov	ax, si
	xor	dx, dx
	mov	cx, 18
	div	cx			/* ax = track, dx = sector-1 */
	inc	dx
	mov	cl, dl			/* sector 1..18 */
	mov	dh, al
	and	dh, 1			/* head 0..1 */
	shr	al, 1
	mov	ch, al			/* cylinder */
	mov	dl, [0x7dfe]
	mov	ax, 0x0201		/* INT 13h read 1 sector */
	int	0x13
	add	bx, 512
	inc	si
	pop	cx
	loop	read_loop
	ret
"""
    asm = X86_16Assembler()
    asm.add_source(boot_src)
    boot_code = bytes(asm.assemble().code)
    if len(boot_code) > 510:
        raise RuntimeError(f"boot sector too large: {len(boot_code)} bytes")
    mbr = boot_code.ljust(510, b"\x00") + b"\x55\xaa"

    code_pad = code.ljust(code_secs * 512, b"\x00")
    data_pad = data.ljust(data_secs * 512, b"\x00")
    img = mbr + code_pad + data_pad
    # Pad to standard 1.44 MB floppy (2880 sectors)
    floppy_size = 2880 * 512
    if len(img) < floppy_size:
        img = img.ljust(floppy_size, b"\x00")
    return img
