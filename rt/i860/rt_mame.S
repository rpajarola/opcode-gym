/*
 * Intel i860 (80860XR / 80860XP) standalone runtime for MAME shadfgtr & bare-metal (MIT License).
 *
 * Linked at 0xfffc0000 (256 KiB RAM in MAME shadfgtr :vid_0, covering reset/trap
 * vector 0xffffff00). Header at 0xfffc0000..0xfffc001f lets MAME's Lua script
 * poll completion and dump the console buffer without any board-specific UART.
 *
 * Installs a live trap trampoline at 0xffffff00 so rt_trap_try catches IT
 * (trap / intovr / illegal), DAT (misaligned / DB watchpoint), IAT, and FT
 * (floating-point trap) cleanly and recovers in supervisor mode.
 */

.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_OTHER,   7

.text
.align 2
/* Fixed 32-byte header at _image_start (0xfffc0000): */
	br	_start
	nop
.globl _hdr_done_flag
_hdr_done_flag:
	.long	0			/* +0x08: 1 = clean exit, 99 = fatal trap */
.globl _hdr_con_len
_hdr_con_len:
	.long	0			/* +0x0c: bytes written to console buffer */
.globl _hdr_con_ptr
_hdr_con_ptr:
	.long	_og_con_buf		/* +0x10: address of console buffer */
.globl _hdr_trap_ctrl_ptr
_hdr_trap_ctrl_ptr:
	.long	_i860_trap_ctrl		/* +0x14: pointer to trap control block */
	.long	0			/* +0x18: reserved */
	.long	0			/* +0x1c: reserved */

.align 2
.globl _start
_start:
	/* Compute PIC base r15 = _image_start */
	call	1f
	nop
1:
	orh	hi16(1b - _image_start), r0, r15
	or	lo16(1b - _image_start), r15, r15
	subu	r1, r15, r15

	/* Clean processor state: supervisor mode, LE data, traps/interrupts clear, FSR=0 */
	st.c	r0, psr
	nop
	st.c	r0, fsr
	nop
	ld.c	epsr, r28
	andnoth	0x0080, r28, r28	/* clear EPSR.BE (little-endian data) */
	andnot	0x2000, r28, r28	/* clear EPSR.IL */
	st.c	r28, epsr
	nop

	/* Set 16-byte aligned stack pointer r2 = _i860_stack_top */
	ldaddr	r2, _i860_stack_top

	/* Install 2-instruction PC-relative trap trampoline at 0xffffff00:
	 *   br  _i860_trap_entry
	 *   nop
	 * Must NOT use `bri` here: PRM §9.1.3 specifies `bri` with any PSR trap
	 * bit set acts as Return-From-Trap and clears IT/IN/IAT/DAT/FT! */
	ldaddr	r28, _i860_trap_entry
	orh	0xffff, r0, r29
	or	0xff00, r29, r29	/* r29 = 0xffffff00 */
	addu	4, r29, r30		/* r30 = 0xffffff04 (PC+4) */
	subu	r28, r30, r30		/* r30 = handler - 0xffffff04 */
	shr	2, r30, r30
	ld32	r31, 0x03ffffff
	and	r30, r31, r30
	orh	0x6800, r30, r30	/* br disp26 */
	st.l	r30, 0(r29)
	ld32	r31, 0xa0000000		/* nop */
	st.l	r31, 4(r29)

	/* Build struct og_rt_ops (40 bytes, 32-bit little-endian):
	 *   +0 flags(u64), +8 scratch_ptr(u64), +16 scratch_size(u64),
	 *   +24 putc, +28 exit, +32 detect, +36 trap_try */
	ldaddr	r16, _i860_ops_buf
	adds	4, r0, r28		/* OG_FLAG_PRIVILEGED */
	st.l	r28, 0(r16)
	st.l	r0, 4(r16)
	ldaddr	r28, _i860_scratch_buf
	st.l	r28, 8(r16)
	st.l	r0, 12(r16)
	adds	4096, r0, r28
	st.l	r28, 16(r16)
	st.l	r0, 20(r16)
	ldaddr	r28, rt_putc
	st.l	r28, 24(r16)
	ldaddr	r28, rt_exit
	st.l	r28, 28(r16)
	ldaddr	r28, rt_detect_cpu
	st.l	r28, 32(r16)
	ldaddr	r28, rt_trap_try
	st.l	r28, 36(r16)

	ldaddr	r17, og_i860_suite
	call	og_run_suite
	nop
	call	rt_exit
	nop

/* void rt_putc(uint64_t ch) -> r16 = ch_lo */
rt_putc:
	ldaddr	r28, _hdr_con_len
	ld.l	0(r28), r29
	ld32	r30, 16380
	subu	r29, r30, r0		/* CC=1 iff r29 >= 16380 */
	bc	1f
	ldaddr	r30, _og_con_buf
	addu	r29, r30, r30
	st.b	r16, 0(r30)
	addu	1, r29, r29
	st.l	r29, 0(r28)
1:
	bri	r1
	nop

/* void rt_exit(uint64_t code) */
rt_exit:
	ldaddr	r28, _hdr_done_flag
	adds	1, r0, r29
	st.l	r29, 0(r28)
2:	br	2b
	nop

/* void rt_detect_cpu(struct og_cpu_info *info) -> r16 = info */
rt_detect_cpu:
	adds	-16, r2, r2
	st.l	r1, 0(r2)
	st.l	r15, 4(r2)

	call	1f
	nop
1:	orh	hi16(1b - _image_start), r0, r15
	or	lo16(1b - _image_start), r15, r15
	subu	r1, r15, r15

	ld.c	epsr, r28
	ld.c	dirbase, r29

	/* raw_id0 = EPSR (+16), raw_id1 = DIRBASE (+24) */
	st.l	r28, 16(r16)
	st.l	r0, 20(r16)
	st.l	r29, 24(r16)
	st.l	r0, 28(r16)

	/* quirks = 0 (+8) */
	st.l	r0, 8(r16)
	st.l	r0, 12(r16)

	/* mode = OG_MODE_STANDALONE (1) at +32 */
	adds	1, r0, r30
	st.l	r30, 32(r16)
	st.l	r0, 36(r16)

	/* mask_rev = stepping = (EPSR >> 8) & 0x1f (+40) */
	shr	8, r28, r30
	and	0x1f, r30, r30
	st.l	r30, 40(r16)
	st.l	r0, 44(r16)

	/* word_bits = 32 (+48), endian_be = 0 (+56) */
	adds	32, r0, r30
	st.l	r30, 48(r16)
	st.l	r0, 52(r16)
	st.l	r0, 56(r16)
	st.l	r0, 60(r16)

	/* Base caps = BASE(1) | FPU(2) | GFX(4) | DIM(8) | TRAPS(0x80) = 0x8f */
	adds	0x8f, r0, r30
	ldaddr	r31, str_cpu_i860xr

	/* EPSR<7:0> PT == 2 => i860XP (adds CAP_I860_XP = 0x10) */
	and	0xff, r28, r29
	btne	2, r29, 2f
	or	0x10, r30, r30
	ldaddr	r31, str_cpu_i860xp
2:
	st.l	r30, 0(r16)
	st.l	r0, 4(r16)
	st.l	r31, 68(r16)

	ldaddr	r30, str_arch_i860
	st.l	r30, 64(r16)
	ldaddr	r30, str_board_mame
	st.l	r30, 72(r16)

	ld.l	0(r2), r1
	ld.l	4(r2), r15
	adds	16, r2, r2
	bri	r1
	nop

/* uint64_t rt_trap_try(r16=fn, r17=ctx, r18=trap_info) -> (r16=0/1, r17=0) */
rt_trap_try:
	adds	-64, r2, r2
	st.l	r1, 0(r2)
	st.l	r3, 4(r2)
	st.l	r4, 8(r2)
	st.l	r5, 12(r2)
	st.l	r6, 16(r2)
	st.l	r7, 20(r2)
	st.l	r8, 24(r2)
	st.l	r9, 28(r2)
	st.l	r10, 32(r2)
	st.l	r11, 36(r2)
	st.l	r12, 40(r2)
	st.l	r13, 44(r2)
	st.l	r14, 48(r2)
	st.l	r15, 52(r2)

	call	1f
	nop
1:	orh	hi16(1b - _image_start), r0, r15
	or	lo16(1b - _image_start), r15, r15
	subu	r1, r15, r15

	ldaddr	r28, _i860_trap_ctrl
	adds	1, r0, r29
	st.l	r29, 0(r28)		/* active = 1 */
	st.l	r18, 4(r28)		/* trap_info ptr */
	ldaddr	r29, _i860_trap_recovered
	st.l	r29, 8(r28)		/* recover_pc */
	st.l	r2, 12(r28)		/* saved sp */
	st.l	r15, 16(r28)		/* saved PIC base */

	/* Call fn(ctx): r30 = fn, r16 = ctx */
	mov	r16, r30
	mov	r17, r16
	calli	r30
	nop

	/* Normal return: clear active, return 0 */
	call	2f
	nop
2:	orh	hi16(2b - _image_start), r0, r15
	or	lo16(2b - _image_start), r15, r15
	subu	r1, r15, r15
	ldaddr	r28, _i860_trap_ctrl
	st.l	r0, 0(r28)
	adds	0, r0, r16
	adds	0, r0, r17
	br	_i860_try_done
	nop

_i860_trap_recovered:
	/* r30 = &_i860_trap_ctrl passed from _i860_trap_entry */
	ld.l	12(r30), r2		/* restore sp */
	ld.l	16(r30), r15		/* restore PIC base */
	adds	1, r0, r16
	adds	0, r0, r17

_i860_try_done:
	ld.l	0(r2), r1
	ld.l	4(r2), r3
	ld.l	8(r2), r4
	ld.l	12(r2), r5
	ld.l	16(r2), r6
	ld.l	20(r2), r7
	ld.l	24(r2), r8
	ld.l	28(r2), r9
	ld.l	32(r2), r10
	ld.l	36(r2), r11
	ld.l	40(r2), r12
	ld.l	44(r2), r13
	ld.l	48(r2), r14
	ld.l	52(r2), r15
	adds	64, r2, r2
	bri	r1
	nop

/* Live i860 trap handler (entered via 0xffffff00 trampoline) */
.align 2
_i860_trap_entry:
	/* Capture PSR and FIR immediately (ld.c fir also unfreezes FIR!) */
	ld.c	psr, r28
	ld.c	fir, r29

	/* Ensure little-endian data mode & clear IL before touching memory */
	ld.c	epsr, r27
	andnoth	0x0080, r27, r27	/* clear EPSR.BE */
	andnot	0x2000, r27, r27	/* clear EPSR.IL */
	st.c	r27, epsr
	nop

	/* Load &_i860_trap_ctrl from fixed header slot 0xfffc0014 */
	orh	0xfffc, r0, r30
	or	0x0014, r30, r30
	ld.l	0(r30), r30
	ld.l	0(r30), r27		/* active? */
	bte	0, r27, _i860_trap_fatal
	st.l	r0, 0(r30)		/* clear active */

	ld.l	4(r30), r26		/* r26 = struct og_trap_info * */
	bte	0, r26, .Ltr_rec

	/* occurred = 1 (+0) */
	adds	1, r0, r25
	st.l	r25, 0(r26)
	st.l	r0, 4(r26)

	/* vector = PSR & 0x1f00 (+16) */
	and	0x1f00, r28, r25
	st.l	r25, 16(r26)
	st.l	r0, 20(r26)

	/* pc = FIR (+24), addr = 0 (+32), status = PSR (+40) */
	st.l	r29, 24(r26)
	st.l	r0, 28(r26)
	st.l	r0, 32(r26)
	st.l	r0, 36(r26)
	st.l	r28, 40(r26)
	st.l	r0, 44(r26)

	/* Map PSR trap bits -> OG_TRAP_* kind (+8) */
	adds	OG_TRAP_OTHER, r0, r24
	and	0x1000, r28, r25	/* PSR.FT */
	btne	0, r25, .Lk_arith
	and	0x0800, r28, r25	/* PSR.DAT */
	btne	0, r25, .Lk_unalign
	and	0x0400, r28, r25	/* PSR.IAT */
	btne	0, r25, .Lk_mem
	and	0x0100, r28, r25	/* PSR.IT */
	bte	0, r25, .Lk_store

	/* Distinguish IT cause by inspecting faulting opcode at FIR */
	ld.l	0(r29), r25
	shr	26, r25, r23
	bte	0x11, r23, .Lk_store	/* trap instruction -> OG_TRAP_OTHER */
	ld32	r23, 0x4c000004		/* intovr */
	bte	r23, r25, .Lk_arith
	adds	OG_TRAP_ILLEGAL, r0, r24
	br	.Lk_store
	nop
.Lk_arith:
	adds	OG_TRAP_ARITH, r0, r24
	br	.Lk_store
	nop
.Lk_unalign:
	adds	OG_TRAP_UNALIGN, r0, r24
	br	.Lk_store
	nop
.Lk_mem:
	adds	OG_TRAP_MEM, r0, r24
.Lk_store:
	st.l	r24, 8(r26)
	st.l	r0, 12(r26)

.Ltr_rec:
	/* Clear FSR & PSR (clears IT/IN/IAT/DAT/FT/DIM/DS/KNF/BR/BW, stays supervisor) */
	st.c	r0, fsr
	nop
	st.c	r0, psr
	nop
	ld.l	8(r30), r31		/* recover_pc */
	bri	r31
	nop

_i860_trap_fatal:
	orh	0xfffc, r0, r28
	or	0x0008, r28, r28
	adds	99, r0, r29
	st.l	r29, 0(r28)
9:	br	9b
	nop

.rodata
str_arch_i860:   .asciz "i860"
str_cpu_i860xr:  .asciz "i860xr"
str_cpu_i860xp:  .asciz "i860xp"
str_board_mame:  .asciz "mame-shadfgtr"

.bss
.align 4
_i860_trap_ctrl:
	.space 32
_i860_ops_buf:
	.space 64
.align 4
_i860_scratch_buf:
	.space 4096
.align 4
_og_con_buf:
	.space 16384
.align 4
	.space 32768
_i860_stack_top:
